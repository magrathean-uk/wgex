// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol
import WGEXEngineInterface

/// Dead-peer detection from the engine's txWithoutRx signal, on the harness clock (no real sleeps).
@Suite(.timeLimit(.minutes(1)))
private struct PeerLossTests {
    private func activeTunnel(killSwitch: Bool) async throws -> (ControllerHarness, Generation, PublicKey) {
        let harness = try ControllerHarness(killSwitch: killSwitch); try await harness.install()
        let epoch = try await harness.start()
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        #expect(await harness.controller.status.phase == .active(epoch))
        return (harness, epoch, peer)
    }

    /// The first no-response window only starts the probe (a forced handshake); status leaves `protected` one RekeyTimeout
    /// later if no handshake came (about 20 s in all), says blocked only when the packet filter blocks, and recovers on handshake.
    @Test(arguments: [false, true])
    func `a dead peer stops being protected five seconds after the first window and recovers on handshake`(killSwitch: Bool) async throws {
        let (harness, epoch, peer) = try await activeTunnel(killSwitch: killSwitch)
        let failedAt = harness.clock.wallNow
        harness.clock.advance(.seconds(15))
        await harness.controller.consume(.txWithoutRx(since: failedAt), generation: epoch)
        #expect(harness.trace.calls.contains("engine.handshake"))
        harness.clock.advance(.seconds(4)); try await harness.controller.tick()
        #expect(await harness.controller.status.protection == .protected)
        harness.clock.advance(.seconds(1)); try await harness.controller.tick()
        let down = await harness.controller.status
        #expect(down.phase == .reasserting(epoch, reason: .endpointRotation))
        #expect(down.protection == (killSwitch ? .blocked : .unprotected))
        guard case .connecting = await harness.ports.policy else { Issue.record("packet filter not back to connecting"); return }
        // Further windows of the same episode keep it down.
        harness.clock.advance(.seconds(15))
        await harness.controller.consume(.txWithoutRx(since: failedAt), generation: epoch)
        try await harness.controller.tick()
        #expect(await harness.controller.status.protection != .protected)

        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        #expect(await harness.controller.status.phase == .active(epoch))
        #expect(await harness.controller.status.protection == .protected)
    }

    /// A healthy PersistentKeepalive tunnel (or one just after a socket bump) sends keepalives the peer never answers, so the
    /// engine reports txWithoutRx. The forced handshake succeeds; status and packet filter must never change.
    @Test(arguments: [false, true])
    func `unanswered keepalives on a live peer never change status or policy`(afterWake: Bool) async throws {
        let (harness, epoch, peer) = try await activeTunnel(killSwitch: true)
        if afterWake {
            try await harness.controller.powerChanged(.sleep)
            harness.clock.advance(.seconds(6))
            try await harness.controller.powerChanged(.wake)
            await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
            #expect(await harness.controller.status.phase == .active(epoch))
        }
        let policy = await harness.ports.policy
        for _ in 0 ..< 3 {
            let since = harness.clock.wallNow
            harness.clock.advance(.seconds(15))
            await harness.controller.consume(.txWithoutRx(since: since), generation: epoch)
            harness.clock.advance(.seconds(1))
            await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
            for _ in 0 ..< 10 {
                harness.clock.advance(.seconds(1)); try await harness.controller.tick()
                let status = await harness.controller.status
                #expect(status.phase == .active(epoch)); #expect(status.protection == .protected)
            }
        }
        #expect(await harness.ports.policy == policy)
    }

    /// An idle tunnel without keepalive sends nothing, so the engine emits nothing: minutes of ticks must not alarm.
    @Test
    func `an idle tunnel with no engine events stays protected`() async throws {
        let (harness, epoch, _) = try await activeTunnel(killSwitch: true)
        for _ in 0 ..< 20 {
            harness.clock.advance(.seconds(30)); try await harness.controller.tick()
        }
        #expect(await harness.controller.status.phase == .active(epoch))
        #expect(await harness.controller.status.protection == .protected)
    }
}
