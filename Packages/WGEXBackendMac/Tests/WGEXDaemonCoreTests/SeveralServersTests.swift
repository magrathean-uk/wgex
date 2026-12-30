// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXEngineInterface

/// A tunnel with two servers: each one is judged, tried again and asked for a handshake by itself, and the tunnel is up for as
/// long as one of them answers.
@Suite(.timeLimit(.minutes(1)))
private struct SeveralServersTests {
    private struct Rig {
        let harness: ControllerHarness
        let epoch: Generation
        /// The server at the literal address 192.0.2.10.
        let first: PublicKey
        /// The server at the name silent.example.test, which resolves to the harness answers.
        let second: PublicKey

        func handshakes(with peer: PublicKey) async -> Int {
            await harness.ports.engine?.askedPeers.filter { $0 == peer }.count ?? 0
        }

        func answer(_ peer: PublicKey) async {
            await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        }

        /// The engine reports `peer` unanswered for one whole window.
        func silence(_ peer: PublicKey) async {
            let since = harness.clock.wallNow
            harness.clock.advance(.seconds(15))
            await harness.controller.consume(.txWithoutRx(peer: peer, since: since), generation: epoch)
        }

        func tick(after seconds: Int) async throws {
            harness.clock.advance(.seconds(seconds))
            try await harness.controller.tick()
        }

        /// Waits for the back-off of `seconds`, lets it end, and waits for the handshake the retry asks `peer` for.
        func retry(after seconds: Int, asking peer: PublicKey) async throws {
            try await waitForCondition { harness.clock.pendingSleeps.contains(.seconds(seconds)) }
            let before = await handshakes(with: peer)
            harness.clock.advance(.seconds(seconds))
            try await waitForCondition {
                let asked = await handshakes(with: peer)
                let idle = await harness.controller.operation == nil
                return asked == before + 1 && idle
            }
        }

        func stop() async throws {
            _ = try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        }
    }

    private func rig(answers: [String], excluding names: [String] = []) async throws -> Rig {
        let harness = try ControllerHarness()
        var profile = harness.profile
        profile.peers[0].endpoint = try Endpoint("192.0.2.10:51820")
        var second = profile.peers[0]
        second.publicKey = try ControllerHarness.publicKey(keyFile: "server.key")
        second.endpoint = try Endpoint("silent.example.test:51820")
        second.allowedIPs = try [IPAddressRange("198.51.100.0/24")]
        profile.peers.append(second)
        profile.exclusions = try TunnelExclusions(entries: names)
        try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        await harness.ports.setAnswers(answers)
        let epoch = try await harness.start()
        return Rig(harness: harness, epoch: epoch, first: profile.peers[0].publicKey, second: second.publicKey)
    }

    @Test
    func `a server that sent nothing is left alone while the other one answers`() async throws {
        let rig = try await rig(answers: ["192.0.2.1", "192.0.2.2"])
        await rig.answer(rig.first)
        for _ in 0 ..< 60 {
            try await rig.tick(after: 5)
        }
        #expect(await rig.harness.controller.status.phase == .active(rig.epoch))
        #expect(await rig.harness.controller.status.protection == .protected)
        #expect(await rig.handshakes(with: rig.second) == 0)
        #expect(!rig.harness.trace.calls.contains("engine.endpoints"))
        try await rig.stop()
    }

    @Test
    func `a silent server is tried at every address and again while the tunnel and the other session go on`() async throws {
        let rig = try await rig(answers: ["192.0.2.1", "192.0.2.2"])
        let harness = rig.harness
        await rig.answer(rig.first)
        let policy = await harness.ports.policy
        let loads = harness.trace.calls.filter { $0.hasPrefix("pf.") }.count

        await rig.silence(rig.second)
        #expect(await rig.handshakes(with: rig.second) == 1)
        try await rig.tick(after: 10) // The second address.
        #expect(await harness.controller.selectedEndpoints[rig.second]?.host == "192.0.2.2")
        #expect(await harness.ports.engine?.movedEndpoints.keys.map(\.self) == [rig.second])
        #expect(await rig.handshakes(with: rig.second) == 2)
        for delay in [5, 10, 20, 40, 80] {
            try await rig.tick(after: 10) // No address left: the back-off is armed.
            try await rig.retry(after: delay, asking: rig.second)
            #expect(await harness.controller.selectedEndpoints[rig.second]?.host == "192.0.2.1")
            // The answers of the working server neither end the episode nor ask the silent one again.
            await rig.answer(rig.first)
            await harness.controller.consume(.txWithoutRx(peer: rig.second, since: harness.clock.wallNow), generation: rig.epoch)
            try await rig.tick(after: 10) // The second address again.
            #expect(await harness.controller.status.phase == .active(rig.epoch))
            #expect(await harness.controller.status.protection == .protected)
        }
        #expect(await rig.handshakes(with: rig.first) == 0, "the working session was renewed for the silent server")
        #expect(await harness.ports.policy == policy)
        #expect(harness.trace.calls.filter { $0.hasPrefix("pf.") }.count == loads, "the working tunnel's rules were loaded again")

        await rig.answer(rig.second)
        try await rig.tick(after: 600)
        #expect(await harness.controller.selectedEndpoints[rig.second]?.host == "192.0.2.2")
        #expect(harness.journal.snapshot().lastGoodAddresses["silent.example.test"] == ["192.0.2.2"])
        try await rig.stop()
    }

    @Test
    func `losing the last server that answers takes the tunnel out of the connected state`() async throws {
        let rig = try await rig(answers: ["192.0.2.1"])
        await rig.answer(rig.first)
        await rig.silence(rig.second)
        try await rig.tick(after: 10)
        try await rig.retry(after: 5, asking: rig.second)
        #expect(await rig.harness.controller.status.protection == .protected)
        await rig.silence(rig.first)
        #expect(await rig.harness.controller.status.protection == .protected)
        try await waitForCondition { rig.harness.clock.pendingSleeps.contains(TunnelController.peerLossGrace) }
        rig.harness.clock.advance(TunnelController.peerLossGrace) // The check runs at its due time, without a tick.
        try await waitForCondition {
            let lost = await rig.harness.controller.status.phase == .reasserting(rig.epoch, reason: .endpointRotation)
            let idle = await rig.harness.controller.operation == nil
            return lost && idle
        }
        #expect(await rig.harness.controller.status.protection == .blocked)
        // One answer is enough to be connected again.
        await rig.answer(rig.second)
        #expect(await rig.harness.controller.status.phase == .active(rig.epoch))
        try await rig.stop()
    }

    /// The working tunnel keeps its rules and its answers, so the ones that became a server address are taken out there too.
    @Test
    func `a silent server found again at an excluded address is no exclusion while the other one answers`() async throws {
        let rig = try await rig(answers: ["192.0.2.1"], excluding: ["excluded.example.test"])
        rig.harness.ports.dns.setTunnelAnswers(["198.51.100.7", "203.0.113.5"])
        await rig.answer(rig.first)
        try await rig.tick(after: 1)
        #expect(try await rig.harness.ports.modifiers.last?.exclusions == [IPAddressRange("198.51.100.7"), IPAddressRange("203.0.113.5")])
        await rig.silence(rig.second)
        try await rig.tick(after: 10)
        await rig.harness.ports.setAnswers(["198.51.100.7"])
        try await rig.retry(after: 5, asking: rig.second)
        #expect(await rig.harness.controller.selectedEndpoints[rig.second]?.host == "198.51.100.7")
        #expect(try await rig.harness.ports.modifiers.last?.exclusions == [IPAddressRange("203.0.113.5")])
        #expect(await rig.harness.controller.status.resolvedExclusions?.map(\.addresses) == [["203.0.113.5"]])
        #expect(await rig.harness.controller.status.protection == .protected)
        try await rig.stop()
    }

    /// Every name was resolved, so the next lookup was minutes away.
    @Test
    func `a name that loses its only address to a server is asked again within the retry wait`() async throws {
        let rig = try await rig(answers: ["192.0.2.1"], excluding: ["excluded.example.test"])
        await rig.answer(rig.first)
        try await rig.tick(after: 1)
        await rig.silence(rig.second)
        try await rig.tick(after: 10)
        await rig.harness.ports.setAnswers(["198.51.100.7"])
        try await rig.retry(after: 5, asking: rig.second)
        #expect(await rig.harness.controller.status.unresolvedExclusions == ["excluded.example.test"])
        rig.harness.ports.dns.setTunnelAnswers(["203.0.113.5"])
        await rig.answer(rig.first)
        try await rig.tick(after: TunnelController.exclusionRetrySeconds)
        #expect(try await rig.harness.ports.modifiers.last?.exclusions == [IPAddressRange("203.0.113.5")])
        try await rig.stop()
    }

    /// Nothing was sent to the first server for so long that its session is over. Its old handshake proves nothing when the
    /// second one, which carries the traffic, stops answering.
    @Test(arguments: [false, true])
    func `an idle server's old handshake does not keep a dead tunnel connected`(idleAnswers: Bool) async throws {
        let rig = try await rig(answers: ["192.0.2.1"])
        await rig.answer(rig.first)
        rig.harness.clock.advance(.seconds(7200))
        await rig.answer(rig.second)
        await rig.silence(rig.second)
        #expect(await rig.handshakes(with: rig.first) == 1)
        #expect(await rig.handshakes(with: rig.second) == 1)
        if idleAnswers {
            await rig.answer(rig.first)
            try await rig.tick(after: 8)
            #expect(await rig.harness.controller.status.phase == .active(rig.epoch))
            #expect(await rig.harness.controller.status.protection == .protected)
        } else {
            try await waitForCondition { rig.harness.clock.pendingSleeps.contains(TunnelController.peerLossGrace) }
            rig.harness.clock.advance(TunnelController.peerLossGrace)
            try await waitForCondition {
                let lost = await rig.harness.controller.status.phase == .reasserting(rig.epoch, reason: .endpointRotation)
                let idle = await rig.harness.controller.operation == nil
                return lost && idle
            }
            #expect(await rig.harness.controller.status.protection == .blocked)
        }
        try await rig.stop()
    }

    /// Between two reports of the silent server only the tick runs. The session of the idle server ends in that time.
    @Test
    func `the tick does not call a tunnel healthy on an expired answer, and the next report asks that server once`() async throws {
        let rig = try await rig(answers: ["192.0.2.1"])
        let controller = rig.harness.controller
        await rig.answer(rig.first)
        rig.harness.clock.advance(.seconds(150))
        await rig.silence(rig.second)
        try await rig.tick(after: 15)
        #expect(await controller.status.health.level == .healthy) // 180 s: the session still stands.
        try await rig.tick(after: 1)
        #expect(await controller.status.health.level == .unresponsive)
        try await rig.tick(after: 1)
        #expect(await controller.status.health.level == .unresponsive)
        #expect(await rig.handshakes(with: rig.first) == 0)
        for _ in 0 ..< 2 {
            await controller.consume(.txWithoutRx(peer: rig.second, since: rig.harness.clock.wallNow), generation: rig.epoch)
            #expect(await rig.handshakes(with: rig.first) == 1)
        }
        await rig.answer(rig.first)
        #expect(await controller.status.health.level == .healthy)
        #expect(await controller.status.phase == .active(rig.epoch))
        try await rig.stop()
    }

    /// The first server has one address and is down; the second one works, but only at its second address.
    @Test
    func `a server's second address is tried while another server has none left`() async throws {
        let rig = try await rig(answers: ["192.0.2.1", "2001:db8::1"])
        let harness = rig.harness
        #expect(await harness.controller.selectedEndpoints[rig.second]?.host == "2001:db8::1")
        try await rig.tick(after: 10)
        #expect(await harness.controller.selectedEndpoints[rig.second]?.host == "192.0.2.1")
        #expect(await harness.ports.engine?.movedEndpoints[rig.second]?.host == "192.0.2.1")
        #expect(await rig.handshakes(with: rig.second) == 1)
        // The retry of the exhausted server does not send the other one back to its first address.
        try await rig.retry(after: 5, asking: rig.first)
        #expect(await harness.controller.selectedEndpoints[rig.second]?.host == "192.0.2.1")
        #expect(await rig.handshakes(with: rig.second) == 1)
        await rig.answer(rig.second)
        #expect(await harness.controller.status.phase == .active(rig.epoch))
        #expect(harness.journal.snapshot().lastGoodAddresses["silent.example.test"] == ["192.0.2.1"])
        try await rig.stop()
    }

    @Test
    func `a failed lookup for the silent server does not disturb the one that answers`() async throws {
        let rig = try await rig(answers: ["192.0.2.1"])
        await rig.answer(rig.first)
        await rig.silence(rig.second)
        try await rig.tick(after: 10)
        try await waitForCondition { rig.harness.clock.pendingSleeps.contains(.seconds(5)) }
        rig.harness.trace.fail(at: "resolver.resolve")
        try await rig.retry(after: 5, asking: rig.second)
        let status = await rig.harness.controller.status
        #expect(status.phase == .active(rig.epoch) && status.protection == .protected)
        #expect(status.recoveryFailureReason == nil)
        try await rig.stop()
    }
}
