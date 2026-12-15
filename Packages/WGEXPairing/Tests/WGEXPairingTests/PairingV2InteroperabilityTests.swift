// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import Synchronization
import Testing
@testable import WGEXPairing

/// Records every frame a link carries in one direction and lets it through unchanged.
private final class FrameRecorder: Sendable {
    private let frames = Mutex<[Data]>([])

    var bodies: [Data] {
        frames.withLock { $0 }.compactMap { try? PairingFrame.decode($0) }
    }

    var hook: InMemoryPairingTransport.Hook {
        { [self] frame in frames.withLock { $0.append(frame) }; return .pass }
    }
}

/// In-memory links have no timeout of their own; the limit turns a stalled exchange into a failure.
@Suite(.timeLimit(.minutes(1)))
private struct PairingV2InteroperabilityTests {
    @Test(arguments: [PairingMode.qr, .manual])
    func `v2 pairs end to end in both modes`(mode: PairingMode) async throws {
        let rig = try await PairingRig.make(mode: mode)
        if mode == .qr {
            let text = try #require(await rig.tv.qrText)
            #expect(text.utf8.count == 95)
        } else {
            #expect(await rig.tv.qrText == nil)
        }
        try await rig.tv.advertise()
        try await rig.handshake(); try await rig.confirm(); try await rig.transfer("multi-peer-split.conf")
        #expect(await rig.sink.stores == 1); #expect(await rig.tv.attempts == 1)
        #expect(await rig.advertisement.stops == 1)
    }

    @Test(arguments: [PairingMode.qr, .manual])
    func `a recorded v1 sender cannot start a session with a v2 TV`(mode: PairingMode) async throws {
        let rig = try await PairingRig.make(mode: mode)
        let pending = await rig.tv.invitation
        let hello = try #require(PairingV1Fixtures.frames(mode == .qr ? "qr-from-sender" : "manual-from-sender").first)
        try await rig.tv.start(transport: rig.tvWire); try await rig.senderWire.send(hello)
        await expectPairingError(.unsupportedVersion) { try await rig.tv.advance() }
        #expect(await rig.tv.state == .failed); #expect(await rig.tv.attempts == 0)
        #expect(await rig.tv.invitation == pending); #expect(await rig.sink.containsCalls == 0)
        await rig.cancel()
    }

    @Test(arguments: [PairingMode.qr, .manual])
    func `a v2 sender meets a recorded v1 TV with a version error and never falls back`(mode: PairingMode) async throws {
        let clock = TestPairingClock()
        var pin: PairingQRPin?
        if mode == .qr {
            pin = try await PairingSession(mode: .qr, sink: RecordingPairingSink(), clock: clock).invitation.pin
        }
        let sender = PairingSender(pin: pin, clock: clock)
        let (tvWire, senderWire) = InMemoryPairingTransport.pair()
        let sent = FrameRecorder()
        await senderWire.setHook(sent.hook)
        try await sender.start(transport: senderWire)
        _ = try await tvWire.receive()
        // The v1 TV's first reply: a key commitment in manual mode, its Reveal in QR mode.
        try await tvWire.send(#require(PairingV1Fixtures.frames(mode == .qr ? "qr-from-tv" : "manual-from-tv").first))
        await expectPairingError(.unsupportedVersion) { try await sender.advance() }
        #expect(await sender.state == .failed); #expect(await sender.retainsKeyMaterial == false)
        #expect(sent.bodies.count == 1); #expect(sent.bodies.first?.first == PairingProtocol.version)
        await expectPairingError(.invalidTransition) { try await sender.start(transport: senderWire) }
    }

    @Test(arguments: [true, false])
    func `a version byte rewritten mid-session fails closed on the receiving side`(towardSender: Bool) async throws {
        let rig = try await PairingRig.make(mode: .manual)
        let downgrade: InMemoryPairingTransport.Hook = { frame in
            guard let message = try? PairingMessage.decode(PairingFrame.decode(frame)), message.kind == .sasCommit
            else { return .pass }
            var altered = frame; altered[4] = 1
            return .substitute(altered)
        }
        await (towardSender ? rig.tvWire : rig.senderWire).setHook(downgrade)
        try await rig.establish()
        if towardSender {
            await expectPairingError(.unsupportedVersion) { try await rig.sender.advance() }
            #expect(await rig.sender.state == .failed)
        } else {
            try await rig.sender.advance()
            await expectPairingError(.unsupportedVersion) { try await rig.tv.advance() }
            #expect(await rig.tv.state == .failed)
        }
        #expect(await rig.tv.attempts == 0); #expect(await rig.sink.stores == 0)
        await rig.cancel()
    }

    @Test(arguments: [PairingMode.qr, .manual])
    func `the TV refuses a sender in the other mode`(tvMode: PairingMode) async throws {
        let sink = RecordingPairingSink(); let clock = TestPairingClock()
        let tv = try PairingSession(mode: tvMode, sink: sink, clock: clock)
        let pending = await tv.invitation
        let sender = PairingSender(pin: tvMode == .qr ? nil : pending.pin, clock: clock)
        let (tvWire, senderWire) = InMemoryPairingTransport.pair()
        try await tv.start(transport: tvWire); try await sender.start(transport: senderWire)
        await expectPairingError(.unexpectedMessage) { try await tv.advance() }
        #expect(await tv.invitation == pending); #expect(await tv.attempts == 0)
        await tv.cancel(); await sender.cancel()
    }

    @Test(arguments: 0 ..< 3)
    func `an altered invitation never reaches a context`(variant: Int) async throws {
        let rig = try await PairingRig.make()
        let pending = await rig.tv.invitation
        let text = try #require(await rig.tv.qrText)
        let altered: String
        if variant == 0 { // The first digest character changed.
            var characters = Array(text); let first = characters.count - 43
            characters[first] = characters[first] == "A" ? "B" : "A"
            altered = String(characters)
        } else if variant == 1 { // Another session ID with the genuine digest.
            altered = text.replacingOccurrences(of: pending.sessionID, with: UUID().uuidString.lowercased())
        } else { // The QR is genuine; a relay substitutes its own key in the Reveal.
            altered = text
            let substitute = try XWingMLKEM768X25519.PrivateKey.generate().publicKey.hpkeRepresentation(kem: PairingProtocol.kem)
            await rig.tvWire.setHook(pairingRewrite(.reveal) { $0[1] = substitute })
        }
        let sender = try PairingSender(pin: PairingQRCodec.decode(altered), clock: rig.clock)
        try await rig.tv.start(transport: rig.tvWire); try await sender.start(transport: rig.senderWire)
        if variant == 1 {
            await expectPairingError(.invalidSessionID) { try await rig.tv.advance() }
        } else {
            try await rig.tv.advance()
            await expectPairingError(.authenticationFailed) { try await sender.advance() }
            await expectPairingError(.closed) { try await rig.tv.advance() }
        }
        #expect(await sender.retainsKeyMaterial == false)
        #expect(await rig.tv.invitation == pending); #expect(await rig.tv.attempts == 0)
        await rig.cancel(); await sender.cancel()
    }

    @Test
    func `a replayed sender stream fails at the nonce commitment before any SAS`() async throws {
        let first = try await PairingRig.make(mode: .manual)
        let sent = FrameRecorder()
        await first.senderWire.setHook(sent.hook)
        try await first.handshake(); try await first.confirm(); try await first.transfer()

        let second = try await PairingRig.make(mode: .manual)
        try await second.tv.start(transport: second.tvWire)
        let frames = sent.bodies
        // Hello, key-commit ack and the old encapsulation are accepted; the old SAS commitment cannot open here.
        for (index, frame) in frames.prefix(5).enumerated() {
            try await second.senderWire.send(frame)
            if index < 4 {
                try await second.tv.advance()
            } else {
                await expectPairingError(.commitmentMismatch) { try await second.tv.advance() }
            }
        }
        #expect(await second.tv.attempts == 0); #expect(await second.tv.shortAuthenticationString == nil)
        #expect(await second.sink.stores == 0)
        await second.cancel()
    }

    @Test
    func `a replayed QR Hello is refused for a fresh invitation`() async throws {
        let first = try await PairingRig.make()
        let sent = FrameRecorder()
        await first.senderWire.setHook(sent.hook)
        try await first.handshake(); try await first.confirm(); try await first.transfer()
        let second = try await PairingRig.make()
        try await second.tv.start(transport: second.tvWire)
        try await second.senderWire.send(#require(sent.bodies.first))
        await expectPairingError(.invalidSessionID) { try await second.tv.advance() }
        await second.cancel()
    }

    @Test
    func `a replayed TV stream fails at the key commitment`() async throws {
        let first = try await PairingRig.make(mode: .manual)
        let sent = FrameRecorder()
        await first.tvWire.setHook(sent.hook)
        try await first.handshake(); try await first.confirm(); try await first.transfer()
        let frames = sent.bodies
        let sender = PairingSender(clock: TestPairingClock())
        let (tvWire, senderWire) = InMemoryPairingTransport.pair()
        try await sender.start(transport: senderWire)
        try await tvWire.send(frames[0]); try await sender.advance()
        try await tvWire.send(frames[1])
        await expectPairingError(.commitmentMismatch) { try await sender.advance() }
        #expect(await sender.retainsKeyMaterial == false)
    }

    @Test(arguments: [true, false])
    func `confirmations and receipts from another session are refused`(receipt: Bool) async throws {
        let first = try await PairingRig.make(mode: .manual)
        let fromTV = FrameRecorder()
        await first.tvWire.setHook(fromTV.hook)
        try await first.handshake(); try await first.confirm(); try await first.transfer()
        let kind: PairingMessage.Kind = receipt ? .receipt : .confirm
        let replay = try #require(fromTV.bodies.first { (try? PairingMessage.decode($0))?.kind == kind })

        let second = try await PairingRig.make(mode: .manual)
        try await second.handshake()
        if receipt {
            try await second.confirm(); try await second.sender.sendProfile(PairingFixtures.profile())
            _ = try await second.tvWire.receive()
        }
        try await second.tvWire.send(replay)
        await expectPairingError(.authenticationFailed) { try await second.sender.advance() }
        #expect(await second.sender.state == (receipt ? .outcomeUnknown : .failed))
        #expect(await second.sink.stores == 0)
        await second.cancel()
    }

    @Test(arguments: [PairingMode.qr, .manual])
    func `recorded v1 frames have no route into either v2 actor`(mode: PairingMode) async throws {
        let frames = try PairingV1Fixtures.all()
        #expect(frames.count == 24); #expect(frames.allSatisfy { $0.first == 1 })
        let sink = RecordingPairingSink(); let clock = TestPairingClock()
        let tv = try PairingSession(mode: mode, sink: sink, clock: clock)
        let pending = await tv.invitation
        for frame in frames {
            // Each frame opens a fresh connection to the same TV: it stays a stray and the QR stays pending.
            let (tvWire, peerOfTV) = InMemoryPairingTransport.pair()
            try await tv.start(transport: tvWire); try await peerOfTV.send(frame)
            await expectPairingError(.unsupportedVersion) { try await tv.advance() }
            #expect(await tv.state == .failed)
            let sender = PairingSender(pin: mode == .qr ? pending.pin : nil, clock: clock)
            let (senderWire, peerOfSender) = InMemoryPairingTransport.pair()
            try await sender.start(transport: senderWire); try await peerOfSender.send(frame)
            await expectPairingError(.unsupportedVersion) { try await sender.advance() }
            #expect(await sender.retainsKeyMaterial == false)
        }
        #expect(await tv.invitation == pending); #expect(await tv.attempts == 0)
        #expect(await sink.containsCalls == 0); #expect(await sink.stores == 0)
        await tv.cancel()
    }

    @Test
    func `a recorded v1 sealed profile at the profile stage never reaches review or storage`() async throws {
        let rig = try await PairingRig.make(mode: .manual)
        try await rig.handshake(); try await rig.confirm()
        let spent = await rig.tv.invitation
        let sealed = try #require(PairingV1Fixtures.frames("manual-from-sender").last)
        #expect(sealed.count > 2 && sealed[1] == 6) // The v1 sealed-profile kind.
        try await rig.senderWire.send(sealed)
        await expectPairingError(.unsupportedVersion) { try await rig.tv.advance() }
        #expect(await rig.sink.containsCalls == 0); #expect(await rig.sink.stores == 0)
        // The attempt is over: its context is gone and the TV offers a fresh invitation.
        #expect(await rig.tv.state == .failed); #expect(await rig.tv.invitation != spent)
        await rig.cancel()
    }
}
