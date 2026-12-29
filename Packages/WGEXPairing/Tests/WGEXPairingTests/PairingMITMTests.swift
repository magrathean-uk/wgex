// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import Synchronization
import Testing
@testable import WGEXPairing

/// One tamper fixture: which mode, which direction, and the zero-based frame on that link whose last byte flips.
private struct PairingTamperCase: Sendable, CustomTestStringConvertible {
    let mode: PairingMode
    let towardTV: Bool
    let frame: Int

    var testDescription: String {
        "\(mode == .qr ? "qr" : "manual") \(towardTV ? "sender to TV" : "TV to sender") frame \(frame)"
    }

    /// Frames each side sends in a complete exchange: manual adds the key commitment round.
    static let all: [Self] = [PairingMode.qr, .manual].flatMap { mode in
        let toTV = mode == .manual ? 7 : 6 // hello, [ack], encapsulation, SAS commit, SAS reveal, confirm, sealed
        let toSender = mode == .manual ? 6 : 5 // [key commit], reveal, SAS commit, SAS reveal, confirm, receipt
        return (0 ..< toTV).map { Self(mode: mode, towardTV: true, frame: $0) }
            + (0 ..< toSender).map { Self(mode: mode, towardTV: false, frame: $0) }
    }

    var isReceipt: Bool {
        !towardTV && frame == (mode == .manual ? 5 : 4)
    }
}

/// Flips the last byte of the n-th frame a link carries and passes every other frame unchanged.
private final class FrameFlipper: Sendable {
    private let target: Int
    private let seen = Mutex(0)

    init(target: Int) {
        self.target = target
    }

    var hook: InMemoryPairingTransport.Hook {
        { [self] frame in
            let index = seen.withLock { value in defer { value += 1 }; return value }
            guard index == target else { return .pass }
            var altered = frame; altered[altered.count - 1] ^= 0x01
            return .substitute(altered)
        }
    }
}

/// Fixed attacker keys, so substitution fixtures are the same on every run.
private enum AttackerKeys {
    static func publicKey(_ byte: UInt8) throws -> Data {
        try XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(repeating: byte, count: 32), publicKey: nil)
            .publicKey.hpkeRepresentation(kem: PairingProtocol.kem)
    }
}

/// Defensive regression for pairing v2: a substituted key, a relay with its own contexts, a late nonce, or any
/// altered frame cannot reach a stored profile, and a relay gets at most three random six-digit comparisons.
@Suite(.timeLimit(.minutes(1)))
private struct PairingMITMTests {
    @Test
    func `a QR made for an attacker key cannot authenticate the genuine TV`() async throws {
        let rig = try await PairingRig.make()
        let pending = await rig.tv.invitation
        let forged = try PairingInvitation(sessionID: pending.sessionID, publicKey: AttackerKeys.publicKey(0xA5))
        let attackerQR = try PairingQRCodec.decode(PairingQRCodec.encode(forged.pin))
        let sender = PairingSender(pin: attackerQR, clock: rig.clock)
        try await rig.tv.start(transport: rig.tvWire); try await sender.start(transport: rig.senderWire)
        try await rig.tv.advance()
        await expectPairingError(.authenticationFailed) { try await sender.advance() }
        await expectPairingError(.closed) { try await rig.tv.advance() }
        #expect(await sender.retainsKeyMaterial == false)
        #expect(await rig.tv.invitation == pending); #expect(await rig.tv.attempts == 0)
        #expect(await rig.sink.stores == 0)
        await rig.cancel(); await sender.cancel()
    }

    @Test
    func `a substituted Reveal key fails the manual key commitment before any encapsulation`() async throws {
        let rig = try await PairingRig.make(mode: .manual)
        let pending = await rig.tv.invitation
        let substitute = try AttackerKeys.publicKey(0x5A)
        await rig.tvWire.setHook(pairingRewrite(.reveal) { $0[1] = substitute })
        try await rig.start()
        try await rig.tv.advance(); try await rig.sender.advance(); try await rig.tv.advance()
        await expectPairingError(.commitmentMismatch) { try await rig.sender.advance() }
        #expect(await rig.sender.retainsKeyMaterial == false)
        await expectPairingError(.closed) { try await rig.tv.advance() }
        #expect(await rig.tv.invitation == pending); #expect(await rig.tv.attempts == 0)
        #expect(await rig.sink.stores == 0)
        await rig.cancel()
    }

    @Test
    func `a key commitment replayed from an earlier connection fails the fresh Reveal`() async throws {
        let first = try await PairingRig.make(mode: .manual)
        let recorded = Mutex<Data?>(nil)
        await first.tvWire.setHook { frame in
            if let message = try? PairingMessage.decode(PairingFrame.decode(frame)), message.kind == .keyCommit {
                recorded.withLock { $0 = frame }
            }
            return .pass
        }
        try await first.start(); try await first.tv.advance()
        // Fail the connection before the encapsulation: the invitation stays unspent and keeps its lifetime.
        try await first.senderWire.send(PairingMessage(.sasCommit, [Data(repeating: 0, count: 32)]).encoded())
        await expectPairingError(.unexpectedMessage) { try await first.tv.advance() }
        await first.sender.cancel()
        let replay = try #require(recorded.withLock { $0 })
        let retry = try await PairingRig.make(tv: first.tv, sink: first.sink, clock: first.clock)
        await retry.tvWire.setHook { frame in
            guard let message = try? PairingMessage.decode(PairingFrame.decode(frame)), message.kind == .keyCommit
            else { return .pass }
            return .substitute(replay)
        }
        try await retry.start(); try await retry.tv.advance(); try await retry.sender.advance(); try await retry.tv.advance()
        await expectPairingError(.commitmentMismatch) { try await retry.sender.advance() }
        #expect(await first.tv.attempts == 0); #expect(await first.sink.stores == 0)
        await retry.cancel()
    }

    @Test
    func `connections that fail before the SAS do not consume the attempt budget`() async throws {
        let rig = try await PairingRig.make(mode: .manual)
        let pending = await rig.tv.invitation
        for _ in 0 ..< 12 {
            let (tvWire, attacker) = InMemoryPairingTransport.pair()
            try await rig.tv.start(transport: tvWire)
            try await attacker.send(PairingMessage(.keyCommitAck, []).encoded())
            await expectPairingError(.unexpectedMessage) { try await rig.tv.advance() }
            #expect(await rig.tv.state == .failed); #expect(await rig.tv.attempts == 0)
        }
        #expect(await rig.tv.invitation == pending)
        let retry = try await PairingRig.make(tv: rig.tv, sink: rig.sink, clock: rig.clock, advertisement: rig.advertisement)
        try await retry.handshake()
        #expect(await rig.tv.attempts == 1); #expect(await rig.sink.stores == 0)
        #expect(await rig.advertisement.starts == 1)
        await retry.cancel()
    }

    /// A relay runs a real TV towards the sender and a real sender towards the TV, so it holds both HPKE contexts.
    /// Each leg's six digits come from its own commit-then-reveal exchange; the relay cannot steer either, and the
    /// TV allows three comparisons in all. A chance match has probability 10^-6 per attempt.
    @Test
    func `a relay with its own contexts gets three random comparisons and no profile`() async throws {
        let sink = RecordingPairingSink(); let clock = TestPairingClock(); let advertisement = TestAdvertisement()
        let tv = try PairingSession(mode: .manual, sink: sink, clock: clock, advertiser: advertisement)
        let relaySink = RecordingPairingSink()
        for attempt in 1 ... PairingSession.maximumAttempts {
            // Leg A: the relay's sender against the genuine TV.
            let towardTV = try await PairingRig.make(tv: tv, sink: sink, clock: clock, advertisement: advertisement)
            // Leg B: the genuine sender against the relay's TV.
            let relayTV = try PairingSession(mode: .manual, sink: relaySink, clock: clock)
            let towardSender = try await PairingRig.make(tv: relayTV, sink: relaySink, clock: clock)
            try await towardTV.handshake(expectedAttempt: attempt)
            try await towardSender.handshake()
            let tvSAS = try #require(await tv.shortAuthenticationString)
            let senderSAS = try #require(await towardSender.sender.shortAuthenticationString)
            // The two legs' digits are independent and may agree by chance, so what the person reads is made to differ.
            let readOnTV = Self.differing(tvSAS, from: senderSAS)
            // The relay confirms its own leg, so the genuine sender reaches the local comparison ...
            try await relayTV.confirmSAS(senderSAS, accepted: true); try await towardSender.sender.advance()
            // ... where the digits the TV shows do not match, and the sender refuses to confirm or seal.
            await expectPairingError(.sasMismatch) { try await towardSender.sender.confirmSAS(readOnTV, accepted: true) }
            await expectPairingError(.invalidTransition) {
                try await towardSender.sender.sendProfile(PairingFixtures.profile())
            }
            await expectPairingError(.rejected) { try await tv.confirmSAS(tvSAS, accepted: false) }
            #expect(await tv.attempts == attempt)
            await towardTV.sender.cancel(); await relayTV.cancel()
            #expect(await towardSender.sender.retainsKeyMaterial == false)
        }
        #expect(await tv.state == .exhausted); #expect(await tv.retainsKeyMaterial == false)
        #expect(await advertisement.stops == 1)
        #expect(await sink.stores == 0); #expect(await relaySink.stores == 0)
        let (wire, peer) = InMemoryPairingTransport.pair()
        await expectPairingError(.attemptsExhausted) { try await tv.start(transport: wire) }
        await peer.close()
    }

    /// `shown` when it is not `expected`; otherwise some other six digits.
    private static func differing(_ shown: String, from expected: String) -> String {
        guard shown == expected else { return shown }
        return expected == "000000" ? "000001" : "000000"
    }

    @Test(arguments: [("123456", "654321"), ("000000", "000000"), ("123456", "123456")])
    func `the relay test always compares different digits`(shown: String, expected: String) {
        #expect(Self.differing(shown, from: expected) != expected)
    }

    @Test(arguments: [true, false])
    func `a late SAS nonce substitution is refused before any digits appear`(towardSender: Bool) async throws {
        let rig = try await PairingRig.make(mode: .manual)
        let ground = Data(repeating: 0x33, count: PairingProtocol.nonceLength)
        await (towardSender ? rig.tvWire : rig.senderWire).setHook(pairingRewrite(.sasReveal) { $0[0] = ground })
        try await rig.establish()
        try await rig.sender.advance(); try await rig.tv.advance()
        if towardSender {
            // The TV reserved its attempt before its final nonce left; the sender shows nothing.
            try await rig.tv.advance()
            await expectPairingError(.commitmentMismatch) { try await rig.sender.advance() }
            #expect(await rig.sender.shortAuthenticationString == nil)
            #expect(await rig.sender.retainsKeyMaterial == false)
            #expect(await rig.tv.attempts == 1)
        } else {
            await expectPairingError(.commitmentMismatch) { try await rig.tv.advance() }
            #expect(await rig.tv.shortAuthenticationString == nil)
            #expect(await rig.tv.attempts == 0)
        }
        #expect(await rig.sink.stores == 0)
        await rig.cancel()
    }

    /// Both users accept whatever their own screen shows, so only the protocol's bindings stand in the way.
    @Test(arguments: PairingTamperCase.all)
    func `any altered frame ends without a stored profile or a reported success`(tamper: PairingTamperCase) async throws {
        let rig = try await PairingRig.make(mode: tamper.mode)
        let flipper = FrameFlipper(target: tamper.frame)
        await (tamper.towardTV ? rig.senderWire : rig.tvWire).setHook(flipper.hook)
        var failed = false
        for step in exchange(rig) {
            do { try await step() } catch { failed = true; break }
        }
        #expect(failed)
        #expect(await rig.sender.state != .completed)
        #expect(await rig.tv.attempts <= 1)
        if tamper.isReceipt {
            // The TV stored an authentic profile; the sender cannot prove it and reports an unknown outcome.
            #expect(await rig.sink.stores == 1); #expect(await rig.tv.state == .completed)
            #expect(await rig.sender.state == .outcomeUnknown)
        } else {
            #expect(await rig.sink.stores == 0); #expect(await rig.tv.state != .completed)
        }
        await rig.cancel()
        #expect(await rig.tv.retainsKeyMaterial == false); #expect(await rig.sender.retainsKeyMaterial == false)
    }

    @Test(arguments: [true, false])
    func `truncated and oversized wire frames close without storing`(oversize: Bool) async throws {
        let rig = try await PairingRig.make()
        await rig.senderWire.setHook { frame in
            .substitute(oversize ? Data([0, 1, 0, 1]) : Data(frame.dropLast()))
        }
        try await rig.start()
        await expectPairingError(oversize ? .frameOverflow : .truncatedFrame) { try await rig.tv.advance() }
        #expect(await rig.tv.attempts == 0); #expect(await rig.sink.stores == 0)
        await rig.cancel()
    }

    @Test
    func `reordered handshake messages fail the state machine`() async throws {
        let rig = try await PairingRig.make(mode: .manual)
        await rig.senderWire.setHook { _ in .reorder }
        try await rig.start() // The Hello is held back.
        try await rig.senderWire.send(PairingMessage(.keyCommitAck, []).encoded()) // The ack overtakes it.
        await expectPairingError(.unexpectedMessage) { try await rig.tv.advance() }
        #expect(await rig.sink.stores == 0); #expect(await rig.tv.attempts == 0)
        await rig.cancel()
    }

    /// The complete exchange as individual steps, with each user accepting the digits on their own screen.
    private func exchange(_ rig: PairingRig) -> [@Sendable () async throws -> Void] {
        let tv = rig.tv; let sender = rig.sender
        var steps: [@Sendable () async throws -> Void] = [
            { try await tv.start(transport: rig.tvWire) }, { try await sender.start(transport: rig.senderWire) },
            { try await tv.advance() },
        ]
        if rig.mode == .manual {
            steps += [{ try await sender.advance() }, { try await tv.advance() }]
        }
        steps += [
            { try await sender.advance() }, // Reveal, then the encapsulation leaves.
            { try await tv.advance() }, // Encapsulation, then the TV's SAS commitment.
            { try await sender.advance() }, // TV commitment, then the sender's commitment and nonce.
            { try await tv.advance() }, { try await tv.advance() }, // Sender commitment and nonce; the TV's nonce leaves.
            { try await sender.advance() }, // TV nonce.
            { let sas = await tv.shortAuthenticationString ?? ""; try await tv.confirmSAS(sas, accepted: true) },
            { try await sender.advance() }, // TV confirmation.
            { let sas = await sender.shortAuthenticationString ?? ""; try await sender.confirmSAS(sas, accepted: true) },
            { try await tv.advance() }, // Sender confirmation.
            { try await sender.sendProfile(PairingFixtures.profile("multi-peer-split.conf")) },
            { try await tv.advance() }, // Sealed profile, then store and receipt.
            { try await sender.advance() }, // Receipt.
        ]
        return steps
    }
}
