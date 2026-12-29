// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXPairing

/// In-memory links have no timeout of their own; the limit turns a stalled exchange into a failure.
@Suite(.timeLimit(.minutes(1)))
private struct PairingV2ReceiverTests {
    @Test(arguments: [
        ("single-peer-full-tunnel.conf", 1, 1), ("multi-peer-split.conf", 2, 1), ("server-two-peers.conf", 2, 1),
        ("ipv6-dual-stack.conf", 1, 0),
    ])
    func `an accepted profile keeps every PSK and every omission`(name: String, peers: Int, keyed: Int) async throws {
        let original = try PairingFixtures.profile(name)
        // Only the IPv4-only full tunnel has its IPv6 blocked by the parser, with one warning and no error.
        let blocked = name == "single-peer-full-tunnel.conf"
        #expect(original.diagnostics.filter { $0.code == .ipv6BlockedIPv4Only }.count == (blocked ? 1 : 0))
        #expect((original.profile.protection.ipv6Policy == .blockOutside) == blocked)
        #expect(!original.diagnostics.contains { $0.severity == .error })
        let fingerprints = try pairingPSKFingerprints(original)
        let flags = Dictionary(uniqueKeysWithValues: original.profile.peers.map { ($0.publicKey, $0.hasPresharedKey) })
        #expect(flags.count == peers); #expect(fingerprints.count == keyed)
        let rig = try await PairingRig.make(mode: keyed == 0 ? .manual : .qr)
        try await rig.handshake(); try await rig.confirm(); try await rig.transfer(name)
        #expect(await rig.sink.stores == 1)
        #expect(await rig.sink.pskFingerprints == fingerprints)
        #expect(await rig.sink.peerFlags == flags)
    }

    @Test(arguments: 0 ..< 6)
    func `nothing reaches review or storage until the profile authenticates`(variant: Int) async throws {
        let rig = try await PairingRig.make(mode: .manual)
        try await rig.handshake()
        let sas = try #require(await rig.tv.shortAuthenticationString)
        let expected: PairingError
        switch variant {
        case 0: // A flipped ciphertext bit.
            try await rig.confirm()
            await rig.senderWire.setHook(pairingRewrite(.sealedProfile) { $0[0][$0[0].count - 1] ^= 1 })
            try await rig.sender.sendProfile(PairingFixtures.profile()); expected = .authenticationFailed
        case 1: // Authenticated but not a valid wg-quick profile.
            try await rig.confirm()
            var configuration = try PairingFixtures.profile()
            configuration.profile.interface.addresses = []; configuration.profile.peers = []
            try await rig.sender.sendProfile(configuration); expected = .invalidProfile
        case 2: // A sealed frame before the sender has confirmed.
            try await rig.tv.confirmSAS(sas, accepted: true)
            let early = try PairingMessage(.sealedProfile, [Data(repeating: 0, count: 17)])
            try await rig.senderWire.send(early.encoded()); expected = .unexpectedMessage
        case 3: // A forged sender confirmation.
            try await rig.tv.confirmSAS(sas, accepted: true)
            try await rig.senderWire.send(PairingMessage(.confirm, [Data(repeating: 0, count: 32)]).encoded())
            expected = .authenticationFailed
        case 4: // The TV's own confirmation reflected back as the sender's.
            try await rig.tv.confirmSAS(sas, accepted: true)
            try await rig.senderWire.send(rig.senderWire.receive()); expected = .authenticationFailed
        default: // A sealed profile from another, fully confirmed session.
            let other = try await PairingRig.make(mode: .manual)
            try await other.handshake(); try await other.confirm()
            try await other.sender.sendProfile(PairingFixtures.profile())
            let replay = try await other.tvWire.receive()
            await other.cancel()
            try await rig.confirm()
            try await rig.senderWire.send(replay); expected = .authenticationFailed
        }
        await expectPairingError(expected) { try await rig.tv.advance() }
        #expect(await rig.sink.containsCalls == 0); #expect(await rig.sink.stores == 0)
        #expect(await rig.tv.state == .failed); #expect(await rig.tv.attempts == 1)
        if variant <= 1 {
            await expectPairingError(.closed) { try await rig.sender.advance() }
            #expect(await rig.sender.state == .outcomeUnknown)
        }
        await rig.cancel()
    }

    @Test(arguments: [true, false])
    func `a declined overwrite or failed store sends no receipt`(declined: Bool) async throws {
        let rig = try await PairingRig.make()
        if declined {
            await rig.sink.configure(scriptedExists: [true])
        } else {
            await rig.sink.configure(failStorage: true)
        }
        try await rig.handshake(); try await rig.confirm()
        try await rig.sender.sendProfile(PairingFixtures.profile())
        await expectPairingError(declined ? .overwriteRejected : .storageFailed) { try await rig.tv.advance() }
        #expect(await rig.sink.stores == 0); #expect(await rig.sink.overwriteRequests == (declined ? 1 : 0))
        await expectPairingError(.closed) { try await rig.sender.advance() }
        #expect(await rig.sender.state == .outcomeUnknown)
        #expect(await rig.tv.state == .failed); #expect(await rig.tv.retainsKeyMaterial) // A fresh invitation, no context.
        await rig.cancel()
    }

    @Test(arguments: [
        ([true, true], true, 1, true), // Existing profile, approved, unchanged.
        ([false, true, true], true, 1, true), // Appeared during review: asked before storing.
        ([true, false, false], true, 1, true), // Vanished after approval: stored without a second prompt.
        ([false, true, false], true, 1, false), // Kept changing: refused.
        ([true, true], false, 1, false), // Existing profile, declined.
    ] as [([Bool], Bool, Int, Bool)])
    func `an approval covers only the destination the user saw`(
        exists: [Bool], allow: Bool, prompts: Int, stored: Bool,
    ) async throws {
        let rig = try await PairingRig.make()
        await rig.sink.configure(allowOverwrite: allow, scriptedExists: exists)
        try await rig.handshake(); try await rig.confirm()
        try await rig.sender.sendProfile(PairingFixtures.profile())
        if stored {
            try await rig.tv.advance(); try await rig.sender.advance()
            #expect(await rig.sender.state == .completed)
        } else {
            await expectPairingError(.overwriteRejected) { try await rig.tv.advance() }
            await rig.cancel()
        }
        #expect(await rig.sink.overwriteRequests == prompts); #expect(await rig.sink.stores == (stored ? 1 : 0))
    }

    @Test
    func `a lost receipt is resolved by the overwrite check and never by a resend`() async throws {
        let sink = RecordingPairingSink()
        let first = try await PairingRig.make(sink: sink)
        await first.tvWire.setHook { frame in
            let message = try? PairingMessage.decode(PairingFrame.decode(frame))
            return message?.kind == .receipt ? .drop : .pass
        }
        try await first.handshake(); try await first.confirm()
        try await first.sender.sendProfile(PairingFixtures.profile())
        try await first.tv.advance(); #expect(await first.tv.state == .completed)
        await expectPairingError(.closed) { try await first.sender.advance() }
        #expect(await first.sender.state == .outcomeUnknown); #expect(await sink.stores == 1)
        await expectPairingError(.invalidTransition) { try await first.sender.sendProfile(PairingFixtures.profile()) }

        // The user pairs again; the TV's existing-profile check shows the first transfer landed.
        let second = try await PairingRig.make(sink: sink)
        try await second.handshake(); try await second.confirm()
        try await second.sender.sendProfile(PairingFixtures.profile())
        await expectPairingError(.overwriteRejected) { try await second.tv.advance() }
        #expect(await sink.overwriteRequests == 1); #expect(await sink.stores == 1)
        await second.cancel()
    }

    @Test(arguments: [true, false])
    func `the store commit is not interrupted by cancellation or expiry`(cancel: Bool) async throws {
        let left = try await Self.commitWhileInterrupted(cancel: cancel)
        let deadline = ContinuousClock.now + .seconds(10)
        while left.tv != nil || left.sink != nil, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(left.tv == nil, "the receiver outlives its session")
        #expect(left.sink == nil, "the sink outlives the receiver")
    }

    /// Weak references only, to see what the exchange leaves alive.
    private struct Probes {
        weak var tv: PairingSession?
        weak var sink: RecordingPairingSink?
    }

    private static func commitWhileInterrupted(cancel: Bool) async throws -> Probes {
        let rig = try await PairingRig.make()
        let during = Mutex<PairingSession.State?>(nil)
        // The sink keeps this hook and the receiver keeps the sink: a strong capture here would never be released.
        await rig.sink.setStoreHook { [weak tv = rig.tv, clock = rig.clock] in
            guard let tv else {
                Issue.record("The receiver was released while it stored")
                return
            }
            if cancel {
                await tv.cancel()
            } else {
                clock.advance(by: .seconds(120)); try? await Task.sleep(for: .milliseconds(20))
            }
            let state = await tv.state
            during.withLock { $0 = state }
        }
        try await rig.handshake(); try await rig.confirm()
        try await rig.sender.sendProfile(PairingFixtures.profile())
        try await rig.tv.advance()
        #expect(during.withLock { $0 } == .storing)
        #expect(await rig.tv.state == .completed); #expect(await rig.sink.stores == 1)
        #expect(await rig.tv.retainsKeyMaterial == false)
        if cancel {
            try await rig.sender.advance(); #expect(await rig.sender.state == .completed)
        } else {
            await expectPairingError(.expired) { try await rig.sender.advance() }
            #expect(await rig.sender.state == .outcomeUnknown)
        }
        return Probes(tv: rig.tv, sink: rig.sink)
    }
}
