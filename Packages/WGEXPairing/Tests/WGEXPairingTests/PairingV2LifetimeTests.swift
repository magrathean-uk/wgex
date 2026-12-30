// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import Testing
@testable import WGEXPairing

/// Reports when the receiver is parked in `receive`, so a timer test can fire at a known point.
private actor ReceiveProbe: PairingTransport {
    private let inner: InMemoryPairingTransport
    private(set) var receiving = false

    init(_ inner: InMemoryPairingTransport) {
        self.inner = inner
    }

    func send(_ message: Data) async throws {
        try await inner.send(message)
    }

    func receive() async throws -> Data {
        receiving = true
        return try await inner.receive()
    }

    func close() async {
        await inner.close()
    }
}

/// Holds back either the first close or the receipt send, until `release` or, for the send, a close.
private actor HoldingTransport: PairingTransport {
    enum Hold { case firstClose, receipt }

    private let inner: InMemoryPairingTransport
    private let hold: Hold
    private var held: CheckedContinuation<Void, Never>?
    private var closes = 0
    private(set) var parked = false

    init(_ inner: InMemoryPairingTransport, hold: Hold) {
        self.inner = inner; self.hold = hold
    }

    func send(_ message: Data) async throws {
        if hold == .receipt, (try? PairingMessage.decode(message))?.kind == .receipt {
            parked = true
            await withCheckedContinuation { held = $0 }
            throw PairingError.closed
        }
        try await inner.send(message)
    }

    func receive() async throws -> Data {
        try await inner.receive()
    }

    func close() async {
        closes += 1
        if hold == .firstClose, closes == 1 {
            parked = true
            await withCheckedContinuation { held = $0 }
        } else if hold == .receipt {
            release()
        }
        await inner.close()
    }

    func release() {
        held?.resume(); held = nil
    }
}

/// In-memory links have no timeout of their own; the limit turns a stalled exchange into a failure.
@Suite(.timeLimit(.minutes(1)))
private struct PairingV2LifetimeTests {
    @Test(arguments: [true, false], [true, false])
    func `cancellation or expiry while a failed connection closes stays terminal`(cancel: Bool, spent: Bool) async throws {
        var rig = try await PairingRig.make()
        let wire = HoldingTransport(rig.tvWire, hold: .firstClose)
        rig.tvOverride = wire
        let failing: Task<Void, any Error>
        if spent {
            try await rig.handshake()
            let sas = try #require(await rig.tv.shortAuthenticationString)
            failing = Task { [tv = rig.tv] in try await tv.confirmSAS(sas, accepted: false) }
        } else {
            try await rig.tv.start(transport: wire)
            try await rig.senderWire.send(Data([0xFF]))
            failing = Task { [tv = rig.tv] in try await tv.advance() }
        }
        #expect(await eventually { await wire.parked })
        if cancel {
            await rig.tv.cancel()
        } else {
            rig.clock.advance(by: .seconds(120))
            let expired = await eventually { [tv = rig.tv] in await tv.state == .expired }
            #expect(expired)
        }
        await wire.release()
        let expected: PairingError = cancel ? .cancelled : .expired
        await expectPairingError(expected) { try await failing.value }
        #expect(await rig.tv.state == (cancel ? .cancelled : .expired))
        await expectPairingError(expected) { try await rig.tv.checkExpiry() }
        #expect(await rig.tv.retainsKeyMaterial == false)
        #expect(await rig.advertisement.stops == 1); #expect(await rig.sink.stores == 0)
    }

    @Test(arguments: [true, false])
    func `a stalled receipt send ends by cancellation or the deadline and the store stands`(cancel: Bool) async throws {
        var rig = try await PairingRig.make()
        let wire = HoldingTransport(rig.tvWire, hold: .receipt)
        rig.tvOverride = wire
        try await rig.handshake(); try await rig.confirm()
        try await rig.sender.sendProfile(PairingFixtures.profile())
        let receiving = Task { [tv = rig.tv] in try await tv.advance() }
        #expect(await eventually { await wire.parked })
        #expect(await rig.tv.state == .completed)
        if cancel {
            await rig.tv.cancel()
        } else {
            rig.clock.advance(by: .seconds(120))
        }
        try await receiving.value
        #expect(await rig.tv.state == .completed); #expect(await rig.sink.stores == 1)
        #expect(await rig.tv.retainsKeyMaterial == false); #expect(await rig.advertisement.stops == 1)
    }

    @Test
    func `a spent invitation is replaced at once and its QR no longer pairs`() async throws {
        let rig = try await PairingRig.make()
        let first = await rig.tv.invitation
        let firstQR = try #require(await rig.tv.qrText)
        try await rig.establish()
        await rig.sender.cancel()
        await expectPairingError(.closed) { try await rig.tv.advance() }
        #expect(await rig.tv.state == .failed); #expect(await rig.tv.attempts == 0)
        let second = await rig.tv.invitation
        #expect(second.sessionID != first.sessionID); #expect(second.publicKey != first.publicKey)
        #expect(await rig.tv.qrText != firstQR); #expect(await rig.tv.retainsKeyMaterial)
        #expect(await rig.tv.invitationIsPending)

        // A sender still holding the spent QR is a stray: refused, and the fresh QR stays as it is.
        let (tvWire, senderWire) = InMemoryPairingTransport.pair()
        let stale = PairingSender(pin: first.pin, clock: rig.clock)
        try await rig.tv.start(transport: tvWire); try await stale.start(transport: senderWire)
        await expectPairingError(.invalidSessionID) { try await rig.tv.advance() }
        #expect(await rig.tv.invitation == second)

        let retry = try await PairingRig.make(tv: rig.tv, sink: rig.sink, clock: rig.clock)
        try await retry.handshake(); try await retry.confirm(); try await retry.transfer()
        #expect(await rig.sink.stores == 1)
    }

    @Test(arguments: 0 ..< 6)
    func `stray or malformed connections leave the pending QR valid`(variant: Int) async throws {
        let rig = try await PairingRig.make()
        let pending = await rig.tv.invitation
        let otherSession = Data(UUID().uuidString.lowercased().utf8)
        let frames: [(Data, PairingError)] = try [
            (Data([0xFF]), .unsupportedVersion),
            (#require(PairingV1Fixtures.frames("qr-from-sender").first), .unsupportedVersion), // A recorded v1 QR Hello.
            (PairingMessage(.hello, [Data([1]), otherSession, Data(count: 32)]).encoded(), .invalidSessionID),
            (PairingMessage(.hello, [Data([2]), Data(), Data(count: 32)]).encoded(), .unexpectedMessage),
            (PairingMessage(.encapsulation, [Data(count: PairingProtocol.encapsulationLength)]).encoded(), .unexpectedMessage),
            (Data([PairingProtocol.version, PairingMessage.Kind.hello.rawValue, 0, 0]), .malformedMessage),
        ]
        let (tvWire, strayWire) = InMemoryPairingTransport.pair()
        try await rig.tv.start(transport: tvWire)
        try await strayWire.send(frames[variant].0)
        await expectPairingError(frames[variant].1) { try await rig.tv.advance() }
        #expect(await rig.tv.state == .failed); #expect(await rig.tv.attempts == 0)
        #expect(await rig.tv.invitation == pending)
        #expect(await rig.tv.invitationIsPending, "the TV must keep showing a code that still works")
        try await rig.handshake()
        #expect(await rig.tv.invitationIsPending == false)
        try await rig.confirm(); try await rig.transfer()
        #expect(await rig.tv.invitationIsPending == false)
    }

    @Test
    func `only one connection runs at a time`() async throws {
        let rig = try await PairingRig.make(mode: .manual)
        try await rig.start(); try await rig.tv.advance()
        let (second, _) = InMemoryPairingTransport.pair()
        await expectPairingError(.invalidTransition) { try await rig.tv.start(transport: second) }
        await expectPairingError(.invalidTransition) { try await rig.tv.advertise() }
        #expect(await rig.tv.state == .awaitingKeyCommitAck)
        try await rig.sender.advance(); try await rig.tv.advance()
        try await rig.sender.advance(); try await rig.tv.advance()
        #expect(await rig.tv.state == .awaitingSASCommit)
        await expectPairingError(.invalidTransition) { try await rig.tv.start(transport: second) }
        await rig.cancel()
    }

    @Test(arguments: [true, false])
    func `a silent connection closes after the pre-authentication window and the QR stays`(waiting: Bool) async throws {
        let rig = try await PairingRig.make()
        let pending = await rig.tv.invitation
        let probe = ReceiveProbe(rig.tvWire)
        try await rig.tv.start(transport: probe)
        if waiting {
            async let receive: Void = rig.tv.advance() // A child task, so the suite time limit can cancel it.
            #expect(await eventually { await probe.receiving })
            rig.clock.advance(by: rig.tv.preAuthenticationWindow)
            do { try await receive; Issue.record("Expected the window to close the connection") }
            catch let error as PairingError { #expect(error == .closed) }
        } else {
            rig.clock.advance(by: rig.tv.preAuthenticationWindow)
            #expect(await eventually { await rig.tv.state == .failed })
        }
        #expect(await rig.tv.state == .failed); #expect(await rig.tv.invitation == pending)
        let retry = try await PairingRig.make(tv: rig.tv, sink: rig.sink, clock: rig.clock)
        try await retry.handshake(); try await retry.confirm(); try await retry.transfer()
    }

    @Test
    func `the window does not apply once the encapsulation has arrived`() async throws {
        let rig = try await PairingRig.make(mode: .manual)
        try await rig.establish()
        rig.clock.advance(by: rig.tv.preAuthenticationWindow + .seconds(30))
        await Task.yield()
        #expect(await rig.tv.state == .awaitingSASCommit)
        try await rig.sender.advance(); try await rig.tv.advance(); try await rig.tv.advance(); try await rig.sender.advance()
        try await rig.confirm(); try await rig.transfer()
    }

    @Test
    func `fresh invitations share one attempt budget`() async throws {
        let sink = RecordingPairingSink(); let clock = TestPairingClock(); let advertisement = TestAdvertisement()
        let tv = try PairingSession(mode: .qr, sink: sink, clock: clock, advertiser: advertisement)
        var sessions: Set<String> = []
        for attempt in 1 ... PairingSession.maximumAttempts {
            await sessions.insert(tv.invitation.sessionID)
            let rig = try await PairingRig.make(tv: tv, sink: sink, clock: clock, advertisement: advertisement)
            try await rig.handshake(expectedAttempt: attempt)
            let sas = try #require(await tv.shortAuthenticationString)
            await expectPairingError(.rejected) { try await tv.confirmSAS(sas, accepted: false) }
            await rig.sender.cancel()
        }
        #expect(sessions.count == PairingSession.maximumAttempts)
        #expect(await tv.state == .exhausted); #expect(await tv.retainsKeyMaterial == false)
        #expect(await tv.invitationIsPending == false)
        let (wire, _) = InMemoryPairingTransport.pair()
        await expectPairingError(.attemptsExhausted) { try await tv.start(transport: wire) }
        #expect(await advertisement.stops == 1); #expect(await sink.stores == 0)
    }

    @Test
    func `a fresh invitation does not extend the parent lifetime`() async throws {
        let rig = try await PairingRig.make()
        let deadline = rig.tv.deadline
        try await rig.establish()
        rig.clock.advance(by: .seconds(100))
        await rig.sender.cancel()
        await expectPairingError(.closed) { try await rig.tv.advance() }
        let retry = try await PairingRig.make(tv: rig.tv, sink: rig.sink, clock: rig.clock)
        try await retry.start(); try await retry.tv.advance()
        rig.clock.advance(by: .seconds(20))
        #expect(rig.clock.now >= deadline)
        await expectPairingError(.expired) { try await retry.tv.checkExpiry() }
        #expect(await rig.tv.state == .expired); #expect(await rig.tv.retainsKeyMaterial == false)
    }

    @Test(arguments: 0 ..< 3)
    func `expiry or cancellation mid-attempt leaves no usable context`(stage: Int) async throws {
        let rig = try await PairingRig.make(mode: .manual)
        try await rig.tv.advertise()
        if stage == 0 {
            try await rig.establish()
        } else {
            try await rig.handshake()
        }
        if stage == 2 {
            try await rig.confirm()
        }
        #expect(await rig.tv.retainsKeyMaterial); #expect(await rig.sender.retainsKeyMaterial)
        rig.clock.advance(by: .seconds(120))
        await expectPairingError(.expired) { try await rig.tv.checkExpiry() }
        await expectPairingError(.expired) { try await rig.sender.checkExpiry() }
        #expect(await rig.tv.state == .expired); #expect(await rig.sender.state == .expired)
        #expect(await rig.tv.retainsKeyMaterial == false); #expect(await rig.sender.retainsKeyMaterial == false)
        await expectPairingError(.expired) { try await rig.tv.confirmSAS("000000", accepted: true) }
        await expectPairingError(.expired) { try await rig.tv.advance() }
        await expectPairingError(.expired) { try await rig.tv.start(transport: rig.tvWire) }
        await expectPairingError(.expired) { try await rig.sender.sendProfile(PairingFixtures.profile()) }
        #expect(await rig.advertisement.stops == 1); #expect(await rig.sink.stores == 0)

        let other = try await PairingRig.make(mode: .manual)
        try await other.handshake()
        await other.tv.cancel()
        #expect(await other.tv.state == .cancelled); #expect(await other.tv.retainsKeyMaterial == false)
        await expectPairingError(.cancelled) { try await other.tv.start(transport: other.tvWire) }
        await other.sender.cancel()
    }

    @Test(arguments: [PairingMode.qr, .manual])
    func `completion drops every key and the session is single use`(mode: PairingMode) async throws {
        let rig = try await PairingRig.make(mode: mode)
        try await rig.tv.advertise()
        try await rig.handshake(); try await rig.confirm(); try await rig.transfer()
        #expect(await rig.tv.retainsKeyMaterial == false); #expect(await rig.sender.retainsKeyMaterial == false)
        #expect(await rig.advertisement.starts == 1); #expect(await rig.advertisement.stops == 1)
        await expectPairingError(.invalidTransition) { try await rig.tv.start(transport: rig.tvWire) }
        await expectPairingError(.invalidTransition) { try await rig.tv.advance() }
    }
}
