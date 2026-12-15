// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import Testing
import WGEXCore
@testable import WGEXPairing

/// A TV written straight from the v2 primitives, independent of `PairingSession`, so a sender defect cannot hide
/// behind a matching receiver defect. Each step sends or receives exactly what the protocol table prescribes.
private struct ScriptedTV {
    let wire: InMemoryPairingTransport
    let mode: PairingMode
    let tvKEM: XWingMLKEM768X25519.PrivateKey
    let invitation: PairingInvitation
    let binding: PairingBinding
    let challenge = Data(repeating: 0x5A, count: 32)
    let nonce = Data(repeating: 0x6B, count: 32)
    var transcript: PairingTranscript
    var recipient: HPKE.Recipient?
    var keys: PairingKeys?
    var encapsulationDigest = Data()

    init(mode: PairingMode, wire: InMemoryPairingTransport) throws {
        self.mode = mode; self.wire = wire
        tvKEM = try XWingMLKEM768X25519.PrivateKey.generate()
        invitation = try PairingInvitation(
            sessionID: UUID().uuidString.lowercased(), publicKey: tvKEM.publicKey.hpkeRepresentation(kem: PairingProtocol.kem),
        )
        binding = try PairingBinding(mode: mode, sessionID: invitation.sessionID)
        transcript = PairingTranscript(mode: mode)
    }

    var pin: PairingQRPin? {
        mode == .qr ? invitation.pin : nil
    }

    var sid: Data {
        Data(invitation.sessionID.utf8)
    }

    mutating func receive(_ kind: PairingMessage.Kind) async throws -> PairingMessage {
        let message = try await PairingMessage.decode(wire.receive(), expecting: [kind])
        try transcript.append(message); return message
    }

    mutating func send(_ message: PairingMessage) async throws {
        try await wire.send(message.encoded()); try transcript.append(message)
    }

    /// Hello, then the Reveal (QR) or the key commitment (manual). The overrides change only what is disclosed.
    mutating func hello(revealKey: Data? = nil, revealSessionID: Data? = nil, revealChallenge: Data? = nil) async throws {
        _ = try await receive(.hello)
        if mode == .manual {
            let commitment = PairingCrypto.keyCommitment(
                binding, transcript: transcript.digest, tvKey: invitation.publicKey, challenge: challenge,
            )
            try await send(PairingMessage(.keyCommit, [sid, commitment]))
            pendingReveal = (revealKey, revealSessionID, revealChallenge)
        } else {
            try await send(PairingMessage(
                .reveal,
                [revealSessionID ?? sid, revealKey ?? invitation.publicKey, revealChallenge ?? challenge],
            ))
        }
    }

    var pendingReveal: (Data?, Data?, Data?) = (nil, nil, nil)

    /// Manual mode: the acknowledgement, then the Reveal that opens the commitment.
    mutating func revealAfterAck() async throws {
        _ = try await receive(.keyCommitAck)
        let (key, session, nonce) = pendingReveal
        try await send(PairingMessage(.reveal, [session ?? sid, key ?? invitation.publicKey, nonce ?? challenge]))
    }

    mutating func encapsulation() async throws {
        let info = PairingCrypto.hpkeInfo(binding, transcript: transcript.digest)
        let message = try await receive(.encapsulation)
        recipient = try HPKE.Recipient(
            privateKey: tvKEM,
            ciphersuite: PairingProtocol.suite,
            info: info,
            encapsulatedKey: message.fields[0],
        )
        encapsulationDigest = transcript.digest
        try await send(PairingMessage(
            .sasCommit,
            [PairingCrypto.sasCommitment(.tv, binding, transcript: encapsulationDigest, nonce: nonce)],
        ))
    }

    mutating func finishSAS() async throws {
        let commitment = try await receive(.sasCommit).fields[0]
        let reveal = try await receive(.sasReveal)
        #expect(PairingCrypto.sasCommitment(.sender, binding, transcript: encapsulationDigest, nonce: reveal.fields[0]) == commitment)
        try await send(PairingMessage(.sasReveal, [nonce]))
        keys = try PairingKeys(exporter: #require(recipient), binding: binding, transcript: transcript.digest)
    }

    mutating func confirm(_ role: PairingRole = .tv, mac: Data? = nil) async throws {
        let keys = try #require(keys)
        let value = mac ?? PairingCrypto.confirmation(keys, role: role, binding: binding, transcript: transcript.digest)
        try await send(PairingMessage(.confirm, [value]))
    }

    mutating func receiveSenderConfirmation() async throws {
        let preceding = transcript.digest
        let message = try await receive(.confirm)
        try PairingCrypto.verifyConfirmation(
            message.fields[0],
            keys: #require(keys),
            role: .sender,
            binding: binding,
            transcript: preceding,
        )
    }

    /// Opens and parses the sealed profile and returns its interface public key; the text never leaves this call.
    mutating func receiveProfile() async throws -> PublicKey {
        let preceding = transcript.digest
        let message = try await receive(.sealedProfile)
        var opening = try #require(recipient)
        var plaintext = try opening.open(message.fields[0], authenticating: PairingCrypto.profileAAD(binding, transcript: preceding))
        var bytes = Array(plaintext)
        plaintext.resetBytes(in: 0 ..< plaintext.count)
        return try parseWgQuick(&bytes).profile.interface.publicKey
    }

    mutating func acknowledge(mac: Data? = nil, transcript override: Data? = nil) async throws {
        let receipt = try PairingCrypto.receipt(#require(keys), binding: binding, transcript: override ?? transcript.digest)
        try await send(PairingMessage(.receipt, [mac ?? receipt]))
    }
}

private struct SenderLink {
    let sender: PairingSender
    let wire: InMemoryPairingTransport
    let clock: TestPairingClock
    var tv: ScriptedTV

    init(mode: PairingMode) throws {
        let (tvWire, senderWire) = InMemoryPairingTransport.pair()
        tv = try ScriptedTV(mode: mode, wire: tvWire)
        clock = TestPairingClock()
        sender = PairingSender(pin: tv.pin, clock: clock); wire = senderWire
    }

    /// Up to the sender's Reveal handling; the TV's overrides choose what it discloses.
    mutating func introduce(revealKey: Data? = nil, revealSessionID: Data? = nil, revealChallenge: Data? = nil) async throws {
        try await sender.start(transport: wire)
        try await tv.hello(revealKey: revealKey, revealSessionID: revealSessionID, revealChallenge: revealChallenge)
        if tv.mode == .manual {
            try await sender.advance(); #expect(await sender.state == .awaitingReveal)
            try await tv.revealAfterAck()
        }
    }

    /// Through both SAS reveals: the sender shows the code and waits for the TV's confirmation.
    mutating func handshake() async throws {
        try await introduce()
        try await sender.advance(); #expect(await sender.state == .awaitingSASCommit)
        try await tv.encapsulation()
        try await sender.advance(); #expect(await sender.state == .awaitingSASReveal)
        try await tv.finishSAS()
        try await sender.advance(); #expect(await sender.state == .awaitingTVConfirmation)
    }

    /// Both confirmations, ending with the sender ready to seal.
    mutating func confirm() async throws {
        let sas = try #require(await sender.shortAuthenticationString)
        try await tv.confirm(); try await sender.advance()
        try await sender.confirmSAS(sas, accepted: true); #expect(await sender.state == .readyToSeal)
        try await tv.receiveSenderConfirmation()
    }

    /// Nothing further reaches the TV: the sender closed its side without sending another frame.
    func expectSilence() async {
        await expectPairingError(.closed) { _ = try await tv.wire.receive() }
    }
}

/// In-memory links have no timeout of their own; the limit turns a stalled exchange into a failure.
@Suite(.timeLimit(.minutes(1)))
private struct PairingV2SenderTests {
    @Test(arguments: [PairingMode.qr, .manual])
    func `sender completes against an independent TV and seals only after both confirmations`(mode: PairingMode) async throws {
        var link = try SenderLink(mode: mode)
        try await link.handshake()
        let sas = try #require(await link.sender.shortAuthenticationString)
        #expect(sas == link.tv.keys?.shortAuthenticationString)
        await expectPairingError(.invalidTransition) { try await link.sender.sendProfile(PairingFixtures.profile()) }
        await expectPairingError(.invalidTransition) { try await link.sender.confirmSAS(sas, accepted: true) }
        try await link.tv.confirm(); try await link.sender.advance()
        #expect(await link.sender.state == .awaitingLocalConfirmation)
        await expectPairingError(.invalidTransition) { try await link.sender.sendProfile(PairingFixtures.profile()) }
        try await link.sender.confirmSAS(sas, accepted: true); #expect(await link.sender.state == .readyToSeal)
        try await link.tv.receiveSenderConfirmation()
        let fixture = try PairingFixtures.profile()
        let expected = fixture.profile.interface.publicKey
        try await link.sender.sendProfile(fixture); #expect(await link.sender.state == .awaitingReceipt)
        await expectPairingError(.invalidTransition) { try await link.sender.sendProfile(PairingFixtures.profile()) }
        #expect(try await link.tv.receiveProfile() == expected)
        try await link.tv.acknowledge(); try await link.sender.advance()
        #expect(await link.sender.state == .completed); #expect(await link.sender.retainsKeyMaterial == false)
    }

    @Test(arguments: [0, 1, 2])
    func `QR pin is checked before any encapsulation exists`(variant: Int) async throws {
        var link = try SenderLink(mode: .qr)
        let otherKey = try XWingMLKEM768X25519.PrivateKey.generate().publicKey.hpkeRepresentation(kem: PairingProtocol.kem)
        let otherSession = Data(UUID().uuidString.lowercased().utf8)
        switch variant {
        case 0: try await link.introduce(revealKey: otherKey)
        case 1: try await link.introduce(revealSessionID: otherSession)
        default: try await link.introduce(revealChallenge: Data(repeating: 0x01, count: 32)) // The challenge is not pinned.
        }
        if variant == 2 {
            try await link.sender.advance(); #expect(await link.sender.state == .awaitingSASCommit)
            await link.sender.cancel(); return
        }
        await expectPairingError(variant == 0 ? .authenticationFailed : .invalidSessionID) { try await link.sender.advance() }
        #expect(await link.sender.state == .failed); #expect(await link.sender.retainsKeyMaterial == false)
        await link.expectSilence()
    }

    @Test(arguments: [0, 1])
    func `manual key commitment must open before any encapsulation exists`(variant: Int) async throws {
        var link = try SenderLink(mode: .manual)
        if variant == 0 {
            let otherKey = try XWingMLKEM768X25519.PrivateKey.generate().publicKey.hpkeRepresentation(kem: PairingProtocol.kem)
            try await link.introduce(revealKey: otherKey)
        } else {
            try await link.introduce(revealChallenge: Data(repeating: 0x01, count: 32))
        }
        await expectPairingError(.commitmentMismatch) { try await link.sender.advance() }
        #expect(await link.sender.state == .failed)
        await link.expectSilence()
    }

    @Test
    func `a non-canonical TV key is refused by the codec before HPKE`() async throws {
        let link = try SenderLink(mode: .qr)
        try await link.sender.start(transport: link.wire)
        _ = try await link.tv.wire.receive()
        var body = Data([PairingProtocol.version, PairingMessage.Kind.reveal.rawValue])
        for field in [link.tv.sid, Data(repeating: 0xFF, count: PairingProtocol.publicKeyLength), Data(repeating: 0, count: 32)] {
            body.append(PairingFrame.lengthBytes(field.count)); body.append(field)
        }
        try await link.tv.wire.send(body)
        await expectPairingError(.invalidKey) { try await link.sender.advance() }
        await link.expectSilence()
    }

    @Test(arguments: 0 ..< 4)
    func `any other version fails closed with no retry or fallback`(variant: Int) async throws {
        let v1Reveal = try #require(PairingV1Fixtures.frames("qr-from-tv").first)
        let frame = [v1Reveal, Data([1, 2]), Data([3, 4]), Data([0])][variant]
        let link = try SenderLink(mode: .qr)
        try await link.sender.start(transport: link.wire)
        _ = try await link.tv.wire.receive() // The one v2 Hello.
        try await link.tv.wire.send(frame)
        await expectPairingError(.unsupportedVersion) { try await link.sender.advance() }
        #expect(await link.sender.state == .failed)
        await expectPairingError(.invalidTransition) { try await link.sender.start(transport: link.wire) }
        await link.expectSilence()
        #expect(throws: PairingError.unsupportedVersion) {
            _ = try PairingQRCodec.decode(PairingV1Fixtures.qr())
        }
    }

    @Test(arguments: [0, 1])
    func `forged or reflected TV confirmation fails before any seal`(variant: Int) async throws {
        var link = try SenderLink(mode: .manual)
        try await link.handshake()
        if variant == 0 {
            try await link.tv.confirm(mac: Data(repeating: 0, count: 32))
        } else {
            try await link.tv.confirm(.sender) // A sender-role MAC, as a reflection would produce.
        }
        await expectPairingError(.authenticationFailed) { try await link.sender.advance() }
        #expect(await link.sender.state == .failed)
        await expectPairingError(.invalidTransition) { try await link.sender.sendProfile(PairingFixtures.profile()) }
        await link.expectSilence()
    }

    @Test(arguments: [true, false])
    func `declined or mismatched local comparison never seals`(declined: Bool) async throws {
        var link = try SenderLink(mode: .qr)
        try await link.handshake()
        try await link.tv.confirm(); try await link.sender.advance()
        let sas = try #require(await link.sender.shortAuthenticationString)
        if declined {
            await expectPairingError(.rejected) { try await link.sender.confirmSAS(sas, accepted: false) }
        } else {
            let wrong = sas == "000000" ? "000001" : "000000"
            await expectPairingError(.sasMismatch) { try await link.sender.confirmSAS(wrong, accepted: true) }
        }
        #expect(await link.sender.state == .failed); #expect(await link.sender.retainsKeyMaterial == false)
        await link.expectSilence()
    }

    @Test(arguments: [false, true])
    func `cancellation is terminal and after sealing reports an unknown outcome`(sealed: Bool) async throws {
        var link = try SenderLink(mode: .qr)
        try await link.handshake()
        if sealed {
            try await link.confirm(); try await link.sender.sendProfile(PairingFixtures.profile())
        }
        let pending = Task { [sender = link.sender] in try await sender.advance() }
        await link.sender.cancel()
        await expectPairingError(.cancelled) { try await pending.value }
        #expect(await link.sender.state == (sealed ? .outcomeUnknown : .cancelled))
        #expect(await link.sender.retainsKeyMaterial == false)
        await expectPairingError(.cancelled) { try await link.sender.sendProfile(PairingFixtures.profile()) }
        await expectPairingError(.cancelled) { try await link.sender.advance() }
    }

    @Test(arguments: [0, 1, 2, 3])
    func `a lost late or forged receipt is an unknown outcome never success or a resend`(variant: Int) async throws {
        var link = try SenderLink(mode: .manual)
        try await link.handshake(); try await link.confirm()
        let beforeSeal = link.tv.transcript.digest
        try await link.sender.sendProfile(PairingFixtures.profile())
        _ = try await link.tv.receiveProfile()
        let expected: PairingError
        switch variant {
        case 0:
            await link.tv.wire.close(); expected = .closed
        case 1:
            let pending = Task { [sender = link.sender] in try await sender.advance() }
            link.clock.advance(by: .seconds(120))
            await expectPairingError(.expired) { try await pending.value }
            #expect(await link.sender.state == .outcomeUnknown)
            return
        case 2:
            try await link.tv.acknowledge(mac: Data(repeating: 0, count: 32)); expected = .authenticationFailed
        default:
            try await link.tv.acknowledge(transcript: beforeSeal); expected = .authenticationFailed // Omits the sealed frame.
        }
        await expectPairingError(expected) { try await link.sender.advance() }
        #expect(await link.sender.state == .outcomeUnknown); #expect(await link.sender.retainsKeyMaterial == false)
        await expectPairingError(.invalidTransition) { try await link.sender.sendProfile(PairingFixtures.profile()) }
    }

    @Test
    func `an oversized profile fails before sealing rather than as an unknown outcome`() async throws {
        var link = try SenderLink(mode: .qr)
        try await link.handshake(); try await link.confirm()
        var configuration = try PairingFixtures.profile()
        configuration.profile.interface.searchDomains = [String(repeating: "a", count: PairingProtocol.maximumProfileLength)]
        do { try await link.sender.sendProfile(configuration); Issue.record("Expected the frame cap to refuse the profile") }
        catch let error as PairingError { #expect(error == .frameOverflow) }
        #expect(await link.sender.state == .failed)
        await link.expectSilence()
    }
}
