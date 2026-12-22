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

    /// Waits (by yielding) until the controller's protection satisfies `condition`; the due-time check runs in its own task.
    private func settle(_ harness: ControllerHarness, until condition: (TunnelStatus) -> Bool) async throws {
        for _ in 0 ..< 2000 {
            if await condition(harness.controller.status), await harness.controller.operation == nil { return }
            try await Task.sleep(for: .milliseconds(2))
        }
    }

    /// The first no-response window only starts the probe (a forced handshake); the peer is declared lost one grace later
    /// (RekeyTimeout + 2 s = 7 s), at its due time and not on the next 5 s tick, so 22 s after the last reply. Status says blocked
    /// only when the packet filter blocks, and recovers on handshake.
    @Test(arguments: [false, true])
    func `a dead peer stops being protected seven seconds after the first window and recovers on handshake`(killSwitch: Bool) async throws {
        let (harness, epoch, peer) = try await activeTunnel(killSwitch: killSwitch)
        let failedAt = harness.clock.wallNow
        harness.clock.advance(.seconds(15))
        await harness.controller.consume(.txWithoutRx(since: failedAt), generation: epoch)
        #expect(harness.trace.calls.contains("engine.handshake"))
        while harness.clock.pendingSleeps.isEmpty { await Task.yield() } // the due-time check is armed
        harness.clock.advance(.milliseconds(6900)); try await harness.controller.tick()
        #expect(await harness.controller.status.protection == .protected)
        harness.clock.advance(.milliseconds(100)) // no tick: the check is scheduled at its due time
        try await settle(harness) { $0.protection != .protected }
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

    /// The forced handshake's retransmission leaves at RekeyTimeout (5 s) plus up to 334 ms of jitter. A live peer that answers
    /// it (here at 5.4 s) must win the race against the check, whether the first window came from unanswered keepalives or
    /// from sends that failed for a few seconds.
    @Test
    func `a peer that answers the first handshake retransmission is never declared lost`() async throws {
        let (harness, epoch, peer) = try await activeTunnel(killSwitch: true)
        let since = harness.clock.wallNow
        harness.clock.advance(.seconds(15))
        await harness.controller.consume(.txWithoutRx(since: since), generation: epoch)
        harness.clock.advance(.milliseconds(5400)) // the retransmission went out; the answer comes back
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        harness.clock.advance(.seconds(10)); try await harness.controller.tick()
        try await Task.sleep(for: .milliseconds(50)) // a stray due-time check would have run by now
        let status = await harness.controller.status
        #expect(status.phase == .active(epoch)); #expect(status.protection == .protected)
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
