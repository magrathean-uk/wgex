// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXEngineInterface

@Suite(.timeLimit(.minutes(1)))
private struct ControllerEndpointTests {
    @Test
    func `candidates rotate after two rekey timeouts without re-resolving healthy endpoints`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let epoch = try await harness.start()
        #expect(await harness.controller.selectedEndpoints.values.first?.host == "2001:db8::1")
        harness.clock.advance(.seconds(9)); try await harness.controller.tick()
        #expect(!harness.trace.calls.contains("engine.endpoints"))
        harness.clock.advance(.seconds(1)); try await harness.controller.tick()
        #expect(await harness.controller.selectedEndpoints.values.first?.host == "192.0.2.1")
        #expect(harness.trace.calls.filter { $0 == "resolver.resolve" }.count == 1)
        #expect(harness.trace.calls.filter { $0 == "engine.endpoints" }.count == 1)
        #expect(await harness.controller.status.protection == .blocked)
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        #expect(await harness.controller.status.phase == .active(epoch))
        #expect(await harness.ports.policy == .connected(interfaceName: "utun-test", endpoints: ["192.0.2.1:51820", "[2001:db8::1]:51820"]))
        harness.clock.advance(.seconds(500)); try await harness.controller.tick()
        #expect(harness.trace.calls.filter { $0 == "resolver.resolve" }.count == 1)
    }

    @Test
    func `all failed candidates back off five to sixty seconds and re-resolve through the underlay`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        await harness.ports.setAnswers(["192.0.2.1"])
        _ = try await harness.start()
        for expected in [5, 10, 20, 40, 60, 60] {
            harness.clock.advance(.seconds(10)); try await harness.controller.tick()
            for _ in 0 ..< 2000 where !harness.clock.pendingSleeps.contains(.seconds(expected)) {
                await Task.yield()
            }
            #expect(harness.clock.pendingSleeps.contains(.seconds(expected)))
            let before = harness.trace.calls.filter { $0 == "resolver.resolve" }.count
            harness.clock.advance(.seconds(expected))
            // Completion notification is the controller status event, with no real-time sleeps.
            while harness.trace.calls.filter({ $0 == "resolver.resolve" }).count == before {
                await Task.yield()
            }
            while await harness.controller.operation != nil {
                await Task.yield()
            }
        }
        #expect(harness.trace.calls.filter { $0 == "resolver.resolve" }.count == 7)
        _ = try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
    }

    @Test(arguments: [true, false])
    func `a due retry that waited for the slot does nothing once it is stale`(replaced: Bool) async throws {
        let harness = try ControllerHarness(); try await harness.install()
        await harness.ports.setAnswers(["192.0.2.1"])
        _ = try await harness.start()
        let controller = harness.controller
        harness.clock.advance(.seconds(10)); try await controller.tick()
        try await waitForCondition { harness.clock.pendingSleeps.contains(.seconds(5)) }
        let parking = Parking()
        let (parked, sink) = AsyncStream<Void>.makeStream()
        let busy = Watched {
            try await controller.maintenance { _, _ in await parking.park(cancellable: false) { sink.yield(()) } }
        }
        defer { busy.cancel(); parking.release() }
        for await _ in parked {
            break
        }
        harness.clock.advance(.seconds(5)) // The retry is due and waits behind the parked operation.
        for _ in 0 ..< 1000 {
            await Task.yield()
        }
        let restart: Watched<Generation>?
        if replaced {
            let before = await controller.currentGeneration
            restart = Watched { try await harness.start() }
            try await waitForCondition { await controller.currentGeneration != before }
        } else {
            restart = nil
            await controller.stopLookingForPeers()
        }
        parking.release()
        _ = try? await busy.outcome()
        _ = try await restart?.outcome().get()
        for _ in 0 ..< 1000 {
            await Task.yield()
        }
        try await waitForCondition { await controller.operation == nil }
        #expect(harness.trace.calls.filter { $0 == "resolver.resolve" }.count == (replaced ? 2 : 1))
        _ = try await controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
    }

    @Test
    func `successful handshake cancels a pending all candidates retry`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        await harness.ports.setAnswers(["192.0.2.1"])
        let epoch = try await harness.start()
        harness.clock.advance(.seconds(10)); try await harness.controller.tick()
        for _ in 0 ..< 2000 where !harness.clock.pendingSleeps.contains(.seconds(5)) {
            await Task.yield()
        }
        #expect(harness.clock.pendingSleeps.contains(.seconds(5)))
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        harness.clock.advance(.seconds(600)); try await harness.controller.tick()
        #expect(harness.trace.calls.filter { $0 == "resolver.resolve" }.count == 1)
        #expect(await harness.controller.status.protection == .protected)
    }

    @Test
    func `health uses engine events and bounds recent events at thirty two`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let epoch = try await harness.start()
        await harness.handshake(epoch)
        await harness.controller.consume(.txWithoutRx(since: harness.clock.wallNow.addingTimeInterval(-15)), generation: epoch)
        #expect(await harness.controller.status.health.level == .degraded(reason: "txWithoutRx"))
        #expect(harness.trace.calls.contains("engine.handshake"))
        harness.clock.advance(.seconds(15)); try await harness.controller.tick()
        #expect(await harness.controller.status.health.level == .unresponsive)
        let peer = try #require(harness.profile.peers.first?.publicKey)
        for _ in 0 ..<
            40
        {
            await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        }
        #expect(await harness.controller.status.health.level == .healthy)
        #expect(await harness.controller.status.recentEvents.count == 32)
        await harness.controller.consume(.txWithoutRx(since: harness.clock.wallNow), generation: epoch.next())
        #expect(await harness.controller.status.health.level == .healthy)
        await #expect(throws: DaemonFailure.controllerOperationFailed) {
            try await harness.controller.pathChanged(ControllerHarness.underlay, satisfied: false)
        }
        #expect(await harness.controller.status.health.level == .offline)
    }

    @Test
    func `path change re-resolves but unchanged endpoints do not force a new handshake`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let epoch = try await harness.start()
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        try await harness.controller.pathChanged(ControllerHarness.underlay, satisfied: true)
        #expect(harness.trace.calls.filter { $0 == "resolver.resolve" }.count == 2)
        #expect(harness.trace.calls.contains("engine.bump"))
        #expect(!harness.trace.calls.contains("engine.handshake"))
        #expect(!harness.trace.calls.contains("engine.endpoints"))
    }

    /// The keepalives that failed while the network was away found the server silent, and nobody could ask it then.
    @Test
    func `a server that fell silent while the network was away is asked when it returns`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let epoch = try await harness.start()
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.handshake(epoch)
        await #expect(throws: DaemonFailure.controllerOperationFailed) {
            try await harness.controller.pathChanged(ControllerHarness.underlay, satisfied: false)
        }
        harness.clock.advance(.seconds(15))
        let since = harness.clock.wallNow.addingTimeInterval(-15)
        await harness.controller.consume(.txWithoutRx(peer: peer, since: since), generation: epoch)
        #expect(!harness.trace.calls.contains("engine.handshake"))
        try await harness.controller.pathChanged(ControllerHarness.underlay, satisfied: true)
        #expect(await harness.controller.status.phase == .reasserting(epoch, reason: .endpointRotation))
        #expect(await harness.controller.status.protection == .blocked)
        #expect(harness.trace.calls.filter { $0 == "engine.handshake" }.count == 1)
        await harness.handshake(epoch)
        #expect(await harness.controller.status.phase == .active(epoch))
        #expect(await harness.controller.status.health.level == .healthy)
    }

    @Test
    func `answers in another order keep the session and only a vanished address moves the server`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let epoch = try await harness.start()
        await harness.handshake(epoch)
        await harness.ports.setAnswers(["2001:db8::2", "192.0.2.1", "2001:db8::1"])
        try await harness.controller.pathChanged(ControllerHarness.underlay, satisfied: true)
        #expect(await harness.controller.selectedEndpoints.values.map(\.host) == ["2001:db8::1"])
        #expect(await harness.controller.status.phase == .active(epoch))
        #expect(!harness.trace.calls.contains("engine.endpoints"))
        #expect(!harness.trace.calls.contains("engine.handshake"))

        await harness.ports.setAnswers(["192.0.2.9"])
        try await harness.controller.pathChanged(ControllerHarness.underlay, satisfied: true)
        #expect(await harness.controller.selectedEndpoints.values.map(\.host) == ["192.0.2.9"])
        #expect(await harness.controller.status.phase == .reasserting(epoch, reason: .endpointRotation))
        #expect(harness.trace.calls.filter { $0 == "engine.handshake" }.count == 1)
        await harness.handshake(epoch)
        #expect(await harness.controller.status.phase == .active(epoch))
    }

    @Test
    func `the address that worked last is tried first whatever its family`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        try harness.journal.mutate(generation: nil) { $0.lastGoodAddresses["peer.example.test"] = ["192.0.2.1"] }
        _ = try await harness.start()
        let peer = try #require(harness.profile.peers.first?.publicKey)
        #expect(await harness.controller.rotation.candidates[peer]?.map(\.host) == ["192.0.2.1", "2001:db8::1"])
    }

    @Test
    func `a new connection says it waits for the server and shows no handshake of the last session`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let first = try await harness.start()
        #expect(await harness.controller.status.awaitsFirstHandshake)
        #expect(await StatusAssessment(status: harness.controller.status, platform: .mac).standing == .connecting)
        harness.clock.advance(.seconds(5)); try await harness.controller.tick()
        #expect(await harness.controller.status.awaitsFirstHandshake)
        await harness.handshake(first)
        #expect(await harness.controller.status.health.level == .healthy)
        #expect(await StatusAssessment(status: harness.controller.status, platform: .mac).standing == .active)

        let second = try await harness.start()
        #expect(await harness.controller.status.phase == .active(second))
        #expect(await harness.controller.status.health.lastHandshake == nil)
        #expect(await harness.controller.status.awaitsFirstHandshake)
        _ = try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
    }

    @Test
    func `silence before the first handshake is still waiting for the server`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let epoch = try await harness.start()
        let peer = try #require(harness.profile.peers.first?.publicKey)
        let since = harness.clock.wallNow.addingTimeInterval(-15)
        await harness.controller.consume(.txWithoutRx(peer: peer, since: since), generation: epoch)
        let status = await harness.controller.status
        #expect(status.phase == .active(epoch) && status.awaitsFirstHandshake)
        #expect(StatusAssessment(status: status, platform: .mac).standing == .connecting)
        _ = try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
    }

    /// Every peer dials in, so there is no server to wait for.
    @Test
    func `a tunnel without an endpoint is not waiting for a server`() async throws {
        let harness = try ControllerHarness()
        var profile = harness.profile; profile.peers[0].endpoint = nil
        try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        let epoch = try await harness.start()
        harness.clock.advance(.seconds(30)); try await harness.controller.tick()
        #expect(await harness.controller.status.phase == .active(epoch))
        #expect(await harness.controller.status.health.level == .healthy)
        #expect(await StatusAssessment(status: harness.controller.status, platform: .mac).standing == .active)
    }

    @Test
    func `a stop that returns after its watchdog leaves the next tunnel's endpoints alone`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); _ = try await harness.start()
        let controller = harness.controller, gate = StepGate(point: .createEngine)
        let engine = try #require(await harness.ports.engine)
        await engine.parkShutdown(using: gate)
        let stop = Task {
            _ = try? await controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        }
        await gate.wait()
        let stale = await controller.operation
        await controller.operationExpired(id: controller.operationID)
        try await controller.reconcileAtStartup()
        _ = try await harness.start()
        let selected = await controller.selectedEndpoints
        #expect(!selected.isEmpty)
        await gate.release()
        _ = await stale?.result
        await stop.value
        #expect(await controller.selectedEndpoints == selected)
        harness.clock.advance(.seconds(10)); try await controller.tick()
        #expect(await controller.selectedEndpoints != selected, "the silent server is still rotated")
    }
}

private extension ControllerEndpointTests {
    /// A tunnel with nothing to send would otherwise wait for its first traffic; one that has sent already shakes hands itself.
    @Test(arguments: [UInt64(0), 148])
    func `a start asks a server for a handshake only when nothing was sent to it yet`(sent: UInt64) async throws {
        let harness = try ControllerHarness(); try await harness.install()
        let peer = try #require(harness.profile.peers.first?.publicKey)
        let engine = harness.trace.makeEngine()
        await engine.setPeers([PeerStatistics(
            publicKey: peer, endpoint: nil, lastHandshake: nil, rxBytes: 0, txBytes: sent, persistentKeepalive: nil,
        )])
        await harness.ports.useEngine(engine)
        _ = try await harness.start()
        #expect(await engine.askedPeers == (sent == 0 ? [peer] : []))
        _ = try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
    }
}
