// SPDX-License-Identifier: MIT

import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXEngineInterface
import WGEXNEProvider

private final class LineSink: ProviderLogSink {
    private let storage = Mutex<[String]>([])
    var lines: [String] {
        storage.withLock { $0 }
    }

    func write(_ line: String) {
        storage.withLock { $0.append(line) }
    }
}

/// A controller whose fake system delivers the opening path update a device's monitor always delivers.
private struct DeviceHarness {
    let clock = TestClock()
    let system: FakeProviderSystem
    let resolver = FakeResolver()
    let factory = RecordingEngineFactory()
    let sink = LineSink()
    let controller: ProviderController
    let profile: TunnelProfile

    init() throws {
        system = FakeProviderSystem(clock: clock)
        profile = try GoldenFixture.profile()
        let factory = factory
        controller = ProviderController(
            system: system, profiles: FakeProfileLoader(profile: profile), secrets: FakeSecretLoader(), resolver: resolver,
            clock: clock, platform: .iOS, engineFactory: { try factory.make($0) }, logSink: sink,
        )
    }

    var engine: FakeEngine {
        factory.engines[factory.engines.count - 1]
    }

    /// Starts the tunnel and waits until the opening update has been taken.
    func startAndSettle() async throws {
        try await controller.startTunnel(profileID: profile.id)
        await eventually { await engine.calls.contains(.bumpSockets(v4: 4, v6: 4)) }
    }
}

@Suite(.timeLimit(.minutes(1)))
private struct DeviceBehaviourTests {
    @Test
    func `the opening path update binds the sockets but never resolves again or reasserts`() async throws {
        let h = try DeviceHarness()
        try await h.startAndSettle()
        #expect(await h.resolver.queries == [nil])
        #expect(await !h.system.reasserting)
        #expect(await !h.engine.calls.contains(.updateEndpoints(count: 1)))
        guard case .active = await h.controller.status.phase else { Issue.record("Not active"); return }
        // The same network again is no change either.
        await h.system.yieldPath(FakeProviderSystem.openingPath)
        await h.controller.sleep(); await h.controller.stopTunnel(reason: 1)
        #expect(await h.resolver.queries == [nil])
        #expect(!h.sink.lines.contains { $0.hasPrefix("Reasserting") || $0.hasPrefix("Path changed") })
    }

    @Test
    func `a move to another network on the same interface resolves again, rebinds and reasserts`() async throws {
        let h = try DeviceHarness()
        try await h.startAndSettle()
        let other = ProviderPath(satisfied: true, interfaceIndex: 4, gateways: ["198.51.100.1"])
        await h.system.yieldPath(other)
        // Reasserting is reported before the sockets move; the handshake is asked for once they have.
        await eventually { await h.engine.calls.contains(.forceHandshake) }
        #expect(await h.system.reasserting)
        #expect(await h.resolver.queries == [nil, 4])
        #expect(await h.engine.calls.filter { $0 == .bumpSockets(v4: 4, v6: 4) }.count == 2)
        // An IPv6-only network on the same interface and gateway is a change too.
        await h.system.yieldPath(ProviderPath(satisfied: true, interfaceIndex: 4, supportsIPv4: false, gateways: ["198.51.100.1"]))
        await eventually { await h.resolver.queries.count == 3 }
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `an opening update that is unsatisfied is a loss of network, and the network that follows is a change`() async throws {
        let clock = TestClock()
        let system = FakeProviderSystem(clock: clock, opening: ProviderPath(satisfied: false))
        let resolver = FakeResolver()
        let sink = LineSink()
        let profile = try GoldenFixture.profile()
        let factory = RecordingEngineFactory()
        let controller = ProviderController(
            system: system, profiles: FakeProfileLoader(profile: profile), secrets: FakeSecretLoader(), resolver: resolver,
            clock: clock, platform: .iOS, engineFactory: { try factory.make($0) }, logSink: sink,
        )
        try await controller.startTunnel(profileID: profile.id)
        await eventually { sink.lines.contains("Path unsatisfied") }
        #expect(await resolver.queries == [nil])
        await system.yieldPath(FakeProviderSystem.openingPath)
        await eventually { await system.reasserting }
        #expect(await resolver.queries == [nil, 4])
        await controller.stopTunnel(reason: 1)
    }

    @Test
    func `a flood of identical engine lines is written once per window with a count`() async throws {
        let h = try DeviceHarness()
        try await h.startAndSettle()
        let message = "Failed to send data packets: network is unreachable"
        for _ in 0 ..< 300 {
            await h.engine.emit(log: EngineLogLine(level: .error, message: message, date: h.clock.wallNow))
        }
        // Lines arrive in order: once this one is written, every line before it has been taken, all in the first window.
        await h.engine.emit(log: EngineLogLine(level: .error, message: "end of the flood", date: h.clock.wallNow))
        await eventually { h.sink.lines.contains("Engine error: end of the flood") }
        #expect(h.sink.lines.count { $0.contains(message) } == 1)
        h.clock.advance(10)
        await h.engine.emit(log: EngineLogLine(level: .error, message: message, date: h.clock.wallNow))
        await eventually { h.sink.lines.contains { $0.contains("(repeated 299 more times)") } }
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `counts still owed when the tunnel stops are written, and distinct texts are never merged`() {
        var coalescer = LogLineCoalescer()
        #expect(coalescer.admit("a", at: 0) == "a")
        #expect(coalescer.admit("a", at: 1) == nil)
        #expect(coalescer.admit("a", at: 2) == nil)
        #expect(coalescer.admit("b", at: 2) == "b")
        #expect(coalescer.admit("a", at: 10) == "a (repeated 2 more times)")
        #expect(coalescer.admit("a", at: 20) == "a")
        #expect(coalescer.admit("b", at: 3) == nil)
        #expect(coalescer.drain() == ["b (repeated 1 more times)"])
        #expect(coalescer.drain().isEmpty)
    }

    @Test
    func `the table of failure codes the extension sends is pinned`() {
        let table: [(TunnelError, ProviderFailureError.Code)] = [
            (.secretsUnavailable, .secretsUnavailable), (.invalidConfiguration(.invalidProfile), .invalidConfiguration),
            (.timedOut, .timedOut), (.engine(code: -5), .engine), (.permissionDenied, .permissionDenied),
            (.backendUnavailable, .other), (.cancelled, .other),
        ]
        for (error, code) in table {
            let bridged = ProviderFailureError.nsError(for: error)
            #expect(bridged.domain == "wgex.provider" && bridged.code == code.rawValue && bridged.userInfo.isEmpty)
        }
        #expect(ProviderFailureError.Code.allCases.map(\.rawValue) == [1, 2, 3, 4, 5, 6])
    }
}
