// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import WGEXCore

/// Pairing TV receiver (protocol version 2, the only LAN version; a v1 or unknown frame fails as `unsupportedVersion`).
///
/// The mode is chosen locally (QR shown, or manual selected on the TV); a Hello for the other mode is refused.
/// One connection runs at a time. Each invitation (session ID and ephemeral X-Wing key) serves one HPKE context:
/// once an encapsulation is accepted it is spent, and a later attempt gets a fresh key and QR under the same
/// 120-second lifetime and three-attempt budget. A connection that fails before that, or that does not reach
/// the encapsulation within the pre-authentication window, leaves the pending QR as it was.
public actor PairingSession {
    public enum State: String, Sendable, CaseIterable {
        case idle, awaitingHello, awaitingKeyCommitAck, awaitingEncapsulation, awaitingSASCommit, awaitingSASReveal
        case awaitingConfirmation, awaitingSenderConfirmation, awaitingProfile, reviewing, storing
        case completed, failed, cancelled, expired, exhausted
    }

    public static let maximumAttempts = 3
    /// What a receipt send still gets when the deadline passed while the store ran.
    private static let receiptGrace: Duration = .seconds(5)
    private static let inbound: [State: PairingMessage.Kind] = [
        .awaitingHello: .hello, .awaitingKeyCommitAck: .keyCommitAck, .awaitingEncapsulation: .encapsulation,
        .awaitingSASCommit: .sasCommit, .awaitingSASReveal: .sasReveal, .awaitingSenderConfirmation: .confirm,
        .awaitingProfile: .sealedProfile,
    ]

    public private(set) var state: State = .idle
    public private(set) var attempts = 0
    public private(set) var shortAuthenticationString: String?
    /// The invitation the TV currently offers; replaced only after an attempt has spent it.
    public private(set) var invitation: PairingInvitation
    public nonisolated let mode: PairingMode
    public nonisolated let deadline: Duration
    public nonisolated let preAuthenticationWindow: Duration
    private let clock: any PairingClock
    private let advertiser: any PairingAdvertising
    private let sink: any PairingProfileSink
    private var invitationKEM: XWingMLKEM768X25519.PrivateKey?
    private var spent = false
    private var transport: any PairingTransport?
    private var connection = 0
    private var expiryTask: Task<Void, Never>?
    private var windowTask: Task<Void, Never>?
    private var advertising = false
    private var busy = false
    private var endError: PairingError?
    private var transcript: PairingTranscript
    private var binding: PairingBinding
    private var challenge = Data()
    private var encapsulationDigest = Data()
    private var sasNonce = Data()
    private var senderSASCommitment = Data()
    private var recipient: HPKE.Recipient?
    private var keys: PairingKeys?

    public init(
        mode: PairingMode, sink: any PairingProfileSink, clock: any PairingClock = ContinuousPairingClock(),
        advertiser: any PairingAdvertising = NoPairingAdvertisement(), preAuthenticationWindow: Duration = .seconds(15),
    ) throws {
        let (key, invitation) = try Self.makeInvitation()
        invitationKEM = key; self.invitation = invitation
        binding = try PairingBinding(mode: mode, sessionID: invitation.sessionID)
        self.mode = mode; self.sink = sink; self.clock = clock; self.advertiser = advertiser
        self.preAuthenticationWindow = preAuthenticationWindow
        deadline = clock.now + .seconds(120)
        transcript = PairingTranscript(mode: mode)
    }

    deinit { expiryTask?.cancel(); windowTask?.cancel() }

    /// The compact QR for the current invitation; nil in manual mode, which shows no code.
    public var qrText: String? {
        mode == .qr ? PairingQRCodec.encode(invitation.pin) : nil
    }

    /// True while the announced invitation can still be used, so the TV must keep showing it: before the first connection, after
    /// one that failed, and until an encapsulation spends it.
    public var invitationIsPending: Bool {
        advertising && invitationKEM != nil && !spent && attempts < Self.maximumAttempts
    }

    /// True while a KEM private key, HPKE context or exporter-derived material is held.
    package var retainsKeyMaterial: Bool {
        invitationKEM != nil || recipient != nil || keys != nil
    }

    /// Accepts one connection. Refused while another is in flight; after a failure, retries within the lifetime and budget.
    public func start(transport: any PairingTransport) async throws {
        try await checkLive()
        guard !busy, state == .idle || state == .failed else { throw PairingError.invalidTransition }
        guard attempts < Self.maximumAttempts else { throw PairingError.attemptsExhausted }
        guard invitationKEM != nil, !spent else { throw PairingError.invalidTransition }
        busy = true; defer { busy = false }
        self.transport = transport; connection += 1
        transcript = PairingTranscript(mode: mode); challenge = Self.random()
        state = .awaitingHello
        armWindow(for: connection)
        do { try await activate() } catch { try await fail(error) }
    }

    /// Call when presenting the receiver UI, before accepting the first connection.
    public func advertise() async throws {
        try await checkLive()
        guard !busy, state == .idle, !advertising else { throw PairingError.invalidTransition }
        busy = true; defer { busy = false }
        do { try await activate() } catch { try await fail(error) }
    }

    /// Receives and handles exactly one message for the current state.
    public func advance() async throws {
        try await checkLive()
        guard !busy, let expected = Self.inbound[state], let transport else { throw PairingError.invalidTransition }
        busy = true; defer { busy = false }
        do {
            let data = try await transport.receive(); try await checkLive()
            let message = try PairingMessage.decode(data, expecting: [expected])
            let preceding = transcript.digest
            try transcript.append(message)
            switch message.kind {
            case .hello: try await hello(message)
            case .keyCommitAck: try await reveal(); state = .awaitingEncapsulation
            case .encapsulation: try await encapsulation(message, preceding: preceding)
            case .sasCommit: senderSASCommitment = message.fields[0]; state = .awaitingSASReveal
            case .sasReveal: try await finishSAS(message)
            case .confirm: try senderConfirmation(message, preceding: preceding)
            case .sealedProfile: try await accept(message, preceding: preceding)
            default: throw PairingError.unexpectedMessage
            }
        } catch { try await fail(error) }
    }

    /// Both the value comparison and acceptance come from the user's visible SAS review.
    public func confirmSAS(_ displayedSAS: String, accepted: Bool) async throws {
        try await checkLive()
        guard !busy, state == .awaitingConfirmation, let keys else { throw PairingError.invalidTransition }
        busy = true; defer { busy = false }
        do {
            guard displayedSAS == shortAuthenticationString else { throw PairingError.sasMismatch }
            guard accepted else { throw PairingError.rejected }
            let mac = PairingCrypto.confirmation(keys, role: .tv, binding: binding, transcript: transcript.digest)
            try await send(PairingMessage(.confirm, [mac]))
            state = .awaitingSenderConfirmation
        } catch { try await fail(error) }
    }

    /// Cancels unless the profile is already being committed; the store outcome then decides the end state. After the commit
    /// it only closes the connection, which ends a receipt send that has stalled.
    public func cancel() async {
        guard state != .storing else { return }
        if state == .completed {
            await transport?.close(); return
        }
        await terminate(.cancelled)
    }

    /// Public for hosts that resume from suspension; the autonomous timer uses the same path.
    public func checkExpiry() async throws {
        try await checkLive()
    }
}

// MARK: - Handshake

private extension PairingSession {
    func hello(_ message: PairingMessage) async throws {
        guard message.mode == mode else { throw PairingError.unexpectedMessage }
        if mode == .qr, message.fields[1] != Data(invitation.sessionID.utf8) {
            throw PairingError.invalidSessionID
        }
        guard mode == .manual else {
            try await reveal(); state = .awaitingEncapsulation; return
        }
        let commitment = PairingCrypto.keyCommitment(
            binding, transcript: transcript.digest, tvKey: invitation.publicKey, challenge: challenge,
        )
        try await send(PairingMessage(.keyCommit, [Data(invitation.sessionID.utf8), commitment]))
        state = .awaitingKeyCommitAck
    }

    func reveal() async throws {
        try await send(PairingMessage(.reveal, [Data(invitation.sessionID.utf8), invitation.publicKey, challenge]))
    }

    /// The one context this invitation will ever serve: the KEM private key is dropped as soon as it exists.
    func encapsulation(_ message: PairingMessage, preceding: Data) async throws {
        guard let invitationKEM else { throw PairingError.invalidTransition }
        spent = true; self.invitationKEM = nil; windowTask?.cancel()
        do {
            recipient = try HPKE.Recipient(
                privateKey: invitationKEM, ciphersuite: PairingProtocol.suite,
                info: PairingCrypto.hpkeInfo(binding, transcript: preceding), encapsulatedKey: message.fields[0],
            )
        } catch { throw PairingError.authenticationFailed }
        encapsulationDigest = transcript.digest
        sasNonce = Self.random()
        let commitment = PairingCrypto.sasCommitment(.tv, binding, transcript: encapsulationDigest, nonce: sasNonce)
        try await send(PairingMessage(.sasCommit, [commitment]))
        state = .awaitingSASCommit
    }

    func finishSAS(_ message: PairingMessage) async throws {
        guard let recipient, let transport else { throw PairingError.invalidTransition }
        let expected = PairingCrypto.sasCommitment(.sender, binding, transcript: encapsulationDigest, nonce: message.fields[0])
        guard PairingEncoding.constantTimeEqual(expected, senderSASCommitment) else { throw PairingError.commitmentMismatch }
        let reveal = try PairingMessage(.sasReveal, [sasNonce])
        defer { sasNonce.resetBytes(in: 0 ..< sasNonce.count) }
        // Reserve the attempt before the TV's final nonce can leave; dropping this reveal cannot evade the budget.
        try transcript.append(reveal)
        let derived = try PairingKeys(exporter: recipient, binding: binding, transcript: transcript.digest)
        keys = derived; shortAuthenticationString = derived.shortAuthenticationString
        attempts += 1
        state = .awaitingConfirmation
        try await transport.send(reveal.encoded()); try await checkLive()
    }

    func senderConfirmation(_ message: PairingMessage, preceding: Data) throws {
        guard let keys else { throw PairingError.invalidTransition }
        try PairingCrypto.verifyConfirmation(message.fields[0], keys: keys, role: .sender, binding: binding, transcript: preceding)
        state = .awaitingProfile
    }
}

// MARK: - Authenticate, review, store, acknowledge

private extension PairingSession {
    /// Opens, parses and reviews before the sink sees anything; a receipt exists only after a successful store.
    func accept(_ message: PairingMessage, preceding: Data) async throws {
        guard var opening = recipient, let keys else { throw PairingError.invalidTransition }
        recipient = nil
        var plaintext: Data
        do { plaintext = try opening.open(message.fields[0], authenticating: PairingCrypto.profileAAD(binding, transcript: preceding)) }
        catch { throw PairingError.authenticationFailed }
        let secret = try SecretBytes(wiping: &plaintext)
        guard secret.count <= PairingProtocol.maximumProfileLength else { throw PairingError.frameOverflow }
        // WGEXCore exposes only array parser input; its inout overload wipes this bounded transient copy.
        var bytes = secret.withUnsafeBytes { Array($0) }
        let configuration = try Self.validatedProfile(&bytes)
        state = .reviewing
        try await review(configuration.profile)
        state = .storing
        // The commit boundary: the sink persists atomically. Neither expiry nor cancellation interrupts it.
        do { try await sink.store(configuration) } catch { throw PairingError.storageFailed }
        let receipt = try PairingMessage(.receipt, [PairingCrypto.receipt(keys, binding: binding, transcript: transcript.digest)])
        // Committed: the result is final whatever happens to the receipt.
        state = .completed
        expiryTask?.cancel()
        await deliver(receipt)
        await dropConnection()
        await stopAdvertising()
    }

    /// Best effort, and bounded: the connection closes at the deadline, which ends a send that never completes.
    func deliver(_ receipt: PairingMessage) async {
        guard let transport else { return }
        windowTask?.cancel()
        let clock = clock; let limit = max(deadline, clock.now + Self.receiptGrace)
        windowTask = Task {
            do { try await clock.sleep(until: limit); await transport.close() } catch {}
        }
        try? await transport.send(receipt.encoded())
    }

    /// Asks before replacing an existing profile, then re-reads the destination: if it changed while the user
    /// reviewed, the review runs again so an approval never covers a destination it did not see.
    func review(_ profile: TunnelProfile) async throws {
        var exists = try await destinationExists(profile)
        for _ in 0 ..< 2 {
            if exists {
                let accepted = await sink.confirmOverwrite(profile)
                try await checkLive()
                guard accepted else { throw PairingError.overwriteRejected }
            }
            let current = try await destinationExists(profile)
            if current == exists {
                return
            }
            exists = current
        }
        throw PairingError.overwriteRejected
    }

    func destinationExists(_ profile: TunnelProfile) async throws -> Bool {
        let exists: Bool
        do { exists = try await sink.contains(publicKey: profile.interface.publicKey) } catch { throw PairingError.storageFailed }
        try await checkLive()
        return exists
    }

    static func validatedProfile(_ bytes: inout [UInt8]) throws -> ParsedConfiguration {
        do {
            let parsed = try parseWgQuick(&bytes)
            guard !parsed.diagnostics.contains(where: { $0.severity == .error }) else { throw PairingError.invalidProfile }
            return parsed
        } catch { throw PairingError.invalidProfile }
    }
}

// MARK: - Lifetime

private extension PairingSession {
    static func makeInvitation() throws -> (XWingMLKEM768X25519.PrivateKey, PairingInvitation) {
        let key = try XWingMLKEM768X25519.PrivateKey.generate()
        let encoded = try key.publicKey.hpkeRepresentation(kem: PairingProtocol.kem)
        return try (key, PairingInvitation(sessionID: UUID().uuidString.lowercased(), publicKey: encoded))
    }

    static func random() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }

    func activate() async throws {
        if expiryTask == nil {
            let clock = clock; let deadline = deadline
            expiryTask = Task { [weak self] in
                do { try await clock.sleep(until: deadline); await self?.expire() } catch {}
            }
        }
        if !advertising {
            try await advertiser.start()
            if state == .cancelled || state == .expired {
                await advertiser.stop(); try await checkLive()
            }
            advertising = true
        }
        try await checkLive()
    }

    /// Closes a connection that has not delivered an encapsulation within the window; the invitation stays pending.
    func armWindow(for connection: Int) {
        windowTask?.cancel()
        let clock = clock; let limit = min(clock.now + preAuthenticationWindow, deadline)
        windowTask = Task { [weak self] in
            do { try await clock.sleep(until: limit); await self?.windowElapsed(connection) } catch {}
        }
    }

    func windowElapsed(_ id: Int) async {
        guard id == connection, !spent, [.awaitingHello, .awaitingKeyCommitAck, .awaitingEncapsulation].contains(state)
        else { return }
        if busy {
            await transport?.close() // The pending receive fails and takes the ordinary failure path.
        } else {
            await dropConnection()
            guard endError == nil else { return } // Cancelled or expired while the connection closed.
            state = .failed
        }
    }

    func send(_ message: PairingMessage) async throws {
        guard let transport else { throw PairingError.closed }
        try await transport.send(message.encoded()); try await checkLive()
        try transcript.append(message)
    }

    func checkLive() async throws {
        if let endError {
            throw endError
        }
        guard state != .completed, state != .storing else { return }
        if clock.now >= deadline {
            await terminate(.expired); throw endError ?? PairingError.expired
        }
        if Task.isCancelled {
            await terminate(.cancelled); throw endError ?? PairingError.cancelled
        }
    }

    func expire() async {
        guard state != .storing else { return }
        await terminate(.expired)
    }

    /// Ends this connection only: transport, context and derived keys go; the invitation may stay pending. The transport is
    /// detached before its close suspends, so cancellation and expiry can run meanwhile; callers then check `endError`.
    func dropConnection() async {
        windowTask?.cancel()
        recipient = nil; keys = nil; shortAuthenticationString = nil
        sasNonce.resetBytes(in: 0 ..< sasNonce.count)
        let closing = transport; transport = nil
        await closing?.close()
    }

    /// A spent invitation is replaced at once, so the TV can show the next QR before the next connection.
    func rotate() throws {
        let (key, next) = try Self.makeInvitation()
        binding = try PairingBinding(mode: mode, sessionID: next.sessionID)
        invitationKEM = key; invitation = next; spent = false
    }

    func terminate(_ terminal: State) async {
        guard ![.completed, .cancelled, .expired, .exhausted].contains(state) else { return }
        if terminal == .expired || terminal == .cancelled || terminal == .exhausted {
            endError = terminal == .expired ? .expired : terminal == .cancelled ? .cancelled : .attemptsExhausted
        }
        state = terminal; invitationKEM = nil
        expiryTask?.cancel()
        await dropConnection()
        await stopAdvertising()
    }

    func stopAdvertising() async {
        if advertising {
            advertising = false; await advertiser.stop()
        }
    }

    func fail(_ error: any Error) async throws -> Never {
        if let endError {
            throw endError
        }
        if Task.isCancelled {
            await terminate(.cancelled); throw PairingError.cancelled
        }
        if clock.now >= deadline, state != .completed {
            await terminate(.expired); throw PairingError.expired
        }
        let mapped = error as? PairingError ?? .authenticationFailed
        if state == .completed {
            throw mapped
        }
        await dropConnection()
        if let endError {
            throw endError
        }
        if attempts >= Self.maximumAttempts {
            await terminate(.exhausted)
        } else if spent {
            do { try rotate(); state = .failed } catch { await terminate(.failed) }
        } else {
            state = .failed
        }
        throw mapped
    }
}
