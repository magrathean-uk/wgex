// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import WGEXCore

/// Pairing sender (protocol version 2, the only LAN version).
///
/// A scanned v2 pin selects QR mode and nil selects manual mode; the version is fixed by the type, so there is no
/// v1 path and no fallback after any error. The profile is sealed once, only after the TV's confirmation has verified
/// and the local user has accepted the same six digits. Any failure after the sealed frame may have left ends in
/// `outcomeUnknown`, never in a silent resend.
public actor PairingSender {
    public enum State: String, Sendable, CaseIterable {
        case idle, awaitingKeyCommit, awaitingReveal, awaitingSASCommit, awaitingSASReveal, awaitingTVConfirmation
        case awaitingLocalConfirmation, readyToSeal, awaitingReceipt
        case completed, outcomeUnknown, failed, cancelled, expired
    }

    private static let inbound: [State: PairingMessage.Kind] = [
        .awaitingKeyCommit: .keyCommit, .awaitingReveal: .reveal, .awaitingSASCommit: .sasCommit,
        .awaitingSASReveal: .sasReveal, .awaitingTVConfirmation: .confirm, .awaitingReceipt: .receipt,
    ]

    public private(set) var state: State = .idle
    public private(set) var shortAuthenticationString: String?
    public nonisolated let mode: PairingMode
    public nonisolated let deadline: Duration
    private let pin: PairingQRPin?
    private let clock: any PairingClock
    private var transport: any PairingTransport?
    private var expiryTask: Task<Void, Never>?
    private var busy = false
    private var endError: PairingError?
    private var transcript: PairingTranscript
    private var binding: PairingBinding?
    private var helloDigest = Data()
    private var keyCommitment = Data()
    private var encapsulationDigest = Data()
    private var tvSASCommitment = Data()
    private var context: HPKE.Sender?
    private var keys: PairingKeys?
    private var sealed = false

    /// Nil selects manual mode; a pin decoded by `PairingQRCodec` selects QR mode.
    public init(pin: PairingQRPin? = nil, clock: any PairingClock = ContinuousPairingClock()) {
        self.pin = pin; mode = pin == nil ? .manual : .qr
        self.clock = clock; deadline = clock.now + .seconds(120)
        transcript = PairingTranscript(mode: mode)
    }

    deinit { expiryTask?.cancel() }

    /// True while HPKE or exporter-derived material is held; false after every terminal state.
    package var retainsKeyMaterial: Bool {
        context != nil || keys != nil
    }

    public func start(transport: any PairingTransport) async throws {
        try await checkLive()
        guard !busy, state == .idle else { throw PairingError.invalidTransition }
        busy = true; defer { busy = false }
        self.transport = transport
        let clock = clock; let deadline = deadline
        expiryTask = Task { [weak self] in
            do { try await clock.sleep(until: deadline); await self?.expire() } catch {}
        }
        do {
            if let pin {
                binding = try PairingBinding(mode: .qr, sessionID: pin.sessionID)
            }
            let hello = try PairingMessage(.hello, [Data([mode.rawValue]), Data((pin?.sessionID ?? "").utf8), Self.random()])
            try await send(hello)
            helloDigest = transcript.digest
            state = mode == .manual ? .awaitingKeyCommit : .awaitingReveal
        } catch { try await fail(error) }
    }

    /// Receives and handles exactly one message for the current state.
    public func advance() async throws {
        try await checkLive()
        guard !busy, let expected = Self.inbound[state] else { throw PairingError.invalidTransition }
        busy = true; defer { busy = false }
        do {
            guard let transport else { throw PairingError.closed }
            let data = try await transport.receive(); try await checkLive()
            let message = try PairingMessage.decode(data, expecting: [expected])
            let preceding = transcript.digest
            try transcript.append(message)
            switch message.kind {
            case .keyCommit: try await receiveKeyCommit(message)
            case .reveal: try await receiveReveal(message)
            case .sasCommit: try await receiveSASCommit(message)
            case .sasReveal: try receiveSASReveal(message)
            case .confirm: try receiveTVConfirmation(message, preceding: preceding)
            case .receipt: try await receiveReceipt(message, preceding: preceding)
            default: throw PairingError.unexpectedMessage
            }
        } catch { try await fail(error) }
    }

    /// The local user's comparison; allowed only once the TV's confirmation has verified.
    public func confirmSAS(_ displayedSAS: String, accepted: Bool) async throws {
        try await checkLive()
        guard !busy, state == .awaitingLocalConfirmation, let keys, let binding else { throw PairingError.invalidTransition }
        busy = true; defer { busy = false }
        do {
            guard displayedSAS == shortAuthenticationString else { throw PairingError.sasMismatch }
            guard accepted else { throw PairingError.rejected }
            let mac = PairingCrypto.confirmation(keys, role: .sender, binding: binding, transcript: transcript.digest)
            try await send(PairingMessage(.confirm, [mac]))
            state = .readyToSeal
        } catch { try await fail(error) }
    }

    /// Seals once. The HPKE context is dropped before the frame leaves, so nothing can be resent on this session.
    public func sendProfile(_ configuration: consuming ParsedConfiguration) async throws {
        try await checkLive()
        guard !busy, state == .readyToSeal, !sealed, var sealing = context, let binding else {
            throw PairingError.invalidTransition
        }
        busy = true; defer { busy = false }
        do {
            let text = try serialiseWgQuick(configuration.profile, secrets: configuration.secrets)
            guard text.byteCount <= PairingProtocol.maximumProfileLength else { throw PairingError.frameOverflow }
            var transient = text.bytes.withUnsafeBytes { Data($0) }
            defer { transient.resetBytes(in: 0 ..< transient.count) }
            let aad = PairingCrypto.profileAAD(binding, transcript: transcript.digest)
            let ciphertext = try sealing.seal(transient, authenticating: aad)
            context = nil; sealed = true
            try await send(PairingMessage(.sealedProfile, [ciphertext]))
            state = .awaitingReceipt
        } catch { try await fail(error) }
    }

    public func cancel() async {
        await end(.cancelled)
    }

    public func checkExpiry() async throws {
        try await checkLive()
    }
}

private extension PairingSender {
    func receiveKeyCommit(_ message: PairingMessage) async throws {
        binding = try PairingBinding(mode: .manual, sessionID: String(decoding: message.fields[0], as: UTF8.self))
        keyCommitment = message.fields[1]
        try await send(PairingMessage(.keyCommitAck, []))
        state = .awaitingReveal
    }

    /// QR: the scanned pin must match before any HPKE context exists. Manual: the earlier key commitment must open.
    func receiveReveal(_ message: PairingMessage) async throws {
        guard let binding else { throw PairingError.invalidTransition }
        let sessionID = String(decoding: message.fields[0], as: UTF8.self)
        let tvKey = message.fields[1]
        guard sessionID == binding.sessionID else { throw PairingError.invalidSessionID }
        if let pin {
            _ = try pin.verify(sessionID: sessionID, publicKey: tvKey)
        } else {
            let expected = PairingCrypto.keyCommitment(binding, transcript: helloDigest, tvKey: tvKey, challenge: message.fields[2])
            guard PairingEncoding.constantTimeEqual(expected, keyCommitment) else { throw PairingError.commitmentMismatch }
        }
        let recipientKey = try PairingPublicKey.validated(tvKey)
        let sender: HPKE.Sender
        do {
            sender = try HPKE.Sender(
                recipientKey: recipientKey, ciphersuite: PairingProtocol.suite,
                info: PairingCrypto.hpkeInfo(binding, transcript: transcript.digest),
            )
        } catch { throw PairingError.invalidKey }
        context = sender
        try await send(PairingMessage(.encapsulation, [sender.encapsulatedKey]))
        encapsulationDigest = transcript.digest
        state = .awaitingSASCommit
    }

    /// Both nonce commitments are fixed before either nonce is revealed; the TV reveals last.
    func receiveSASCommit(_ message: PairingMessage) async throws {
        guard let binding else { throw PairingError.invalidTransition }
        tvSASCommitment = message.fields[0]
        var nonce = Self.random()
        defer { nonce.resetBytes(in: 0 ..< nonce.count) }
        let commitment = PairingCrypto.sasCommitment(.sender, binding, transcript: encapsulationDigest, nonce: nonce)
        try await send(PairingMessage(.sasCommit, [commitment]))
        try await send(PairingMessage(.sasReveal, [nonce]))
        state = .awaitingSASReveal
    }

    func receiveSASReveal(_ message: PairingMessage) throws {
        guard let binding, let context else { throw PairingError.invalidTransition }
        let expected = PairingCrypto.sasCommitment(.tv, binding, transcript: encapsulationDigest, nonce: message.fields[0])
        guard PairingEncoding.constantTimeEqual(expected, tvSASCommitment) else { throw PairingError.commitmentMismatch }
        let derived = try PairingKeys(exporter: context, binding: binding, transcript: transcript.digest)
        keys = derived; shortAuthenticationString = derived.shortAuthenticationString
        state = .awaitingTVConfirmation
    }

    func receiveTVConfirmation(_ message: PairingMessage, preceding: Data) throws {
        guard let keys, let binding else { throw PairingError.invalidTransition }
        try PairingCrypto.verifyConfirmation(message.fields[0], keys: keys, role: .tv, binding: binding, transcript: preceding)
        state = .awaitingLocalConfirmation
    }

    func receiveReceipt(_ message: PairingMessage, preceding: Data) async throws {
        guard let keys, let binding else { throw PairingError.invalidTransition }
        try PairingCrypto.verifyReceipt(message.fields[0], keys: keys, binding: binding, transcript: preceding)
        await end(.completed)
    }

    func send(_ message: PairingMessage) async throws {
        guard let transport else { throw PairingError.closed }
        try await transport.send(message.encoded()); try await checkLive()
        try transcript.append(message)
    }

    static func random() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }

    func checkLive() async throws {
        if let endError {
            throw endError
        }
        guard state != .completed else { return }
        if clock.now >= deadline {
            await end(.expired); throw endError ?? PairingError.expired
        }
        if Task.isCancelled {
            await end(.cancelled); throw endError ?? PairingError.cancelled
        }
    }

    func expire() async {
        await end(.expired)
    }

    /// Idempotent. After a sealed frame may have left, every unhappy end is `outcomeUnknown`.
    func end(_ terminal: State) async {
        guard ![.completed, .outcomeUnknown, .failed, .cancelled, .expired].contains(state) else { return }
        if terminal == .expired || terminal == .cancelled {
            endError = terminal == .expired ? .expired : .cancelled
        }
        state = sealed && terminal != .completed ? .outcomeUnknown : terminal
        context = nil; keys = nil; expiryTask?.cancel()
        await transport?.close()
    }

    func fail(_ error: any Error) async throws -> Never {
        if let endError {
            throw endError
        }
        if Task.isCancelled {
            await end(.cancelled); throw PairingError.cancelled
        }
        if clock.now >= deadline, state != .completed {
            await end(.expired); throw PairingError.expired
        }
        await end(.failed)
        throw error as? PairingError ?? .authenticationFailed
    }
}
