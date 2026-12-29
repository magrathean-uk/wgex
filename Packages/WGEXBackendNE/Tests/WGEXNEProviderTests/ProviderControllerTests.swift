// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXEngineInterface
import WGEXNEProvider

private struct Harness {
    let clock: TestClock
    let system: FakeProviderSystem
    let resolver: FakeResolver
    let engine: FakeEngine
    let controller: ProviderController
    let profile: TunnelProfile

    init(delay: TimeInterval = 0, engineFailure: Bool = false) throws {
        clock = TestClock()
        system = FakeProviderSystem(clock: clock, delay: delay, opening: nil)
        resolver = FakeResolver()
        engine = try FakeEngine(configuration: EngineConfiguration(tun: .networkExtension(descriptor: 42)))
        if engineFailure {
            engine.faults.arm("up", error: EngineError.state)
        }
        profile = try GoldenFixture.profile()
        let engine = engine
        controller = ProviderController(
            system: system, profiles: FakeProfileLoader(profile: profile), secrets: FakeSecretLoader(), resolver: resolver,
            clock: clock, platform: .iOS, engineFactory: { configuration in
                #expect(configuration.tun == .networkExtension(descriptor: 42))
                #expect(configuration.mobileQuirks)
                #expect(configuration.processLimits == .constrained)
                return engine
            },
        )
    }

    func start() async throws {
        try await controller.startTunnel(profileID: profile.id)
    }

    func handshake(age: TimeInterval = 0) async {
        let at = clock.wallNow.addingTimeInterval(-age)
        await engine.emit(.handshakeCompleted(peer: profile.peers[0].publicKey, at: at))
        await eventually { await controller.status.health.lastHandshake == at }
    }
}

@Suite(.timeLimit(.minutes(1)))
private struct ProviderControllerTests {
    @Test
    func `start configures then up and reason 17 stops down before clearing settings`() async throws {
        let h = try Harness()
        try await h.start()
        guard case .active = await h.controller.status.phase else { Issue.record("Not active"); return }
        #expect(await h.system.descriptors == 1)
        let opening = await h.engine.calls
        #expect(opening.count == 2 && opening.last == .up)
        if case .setConfiguration = opening.first {} else { Issue.record("The engine was not configured first") }
        // Preparing the start cleared settings too: only what follows belongs to the stop.
        let applied = await h.system.settings.count
        await h.engine.suspendShutdown()
        let stop = Task { await h.controller.stopTunnel(reason: 17) }
        await eventually { await h.engine.isShutDown }
        #expect(await h.engine.calls.suffix(2) == [.down, .shutdown])
        #expect(await h.system.settings.count == applied)
        await h.engine.resumeShutdown()
        await stop.value
        #expect(await Array(h.system.settings.dropFirst(applied)) == [nil])
        #expect(await h.controller.lastStopReason == 17)
        #expect(await h.controller.status == .idle)
    }

    @Test
    func `RT02 ten second settings deadline fails and clears without creating engine`() async throws {
        let h = try Harness(delay: 20)
        let start = Task { try await h.start() }
        await eventually { h.clock.sleeperCount == 2 }
        h.clock.advance(10)
        await #expect(throws: TunnelError.timedOut) { try await start.value }
        #expect(await h.engine.calls.isEmpty)
        #expect(await h.system.descriptors == 0)
        #expect(await h.system.settings.last == .some(nil))
        #expect(await h.controller.status.phase == .failed(.timedOut, blockedByPolicy: false, needsSecrets: false))
    }

    @Test
    func `engine failure tears down every acquired resource`() async throws {
        let h = try Harness(engineFailure: true)
        await #expect(throws: (any Error).self) { try await h.start() }
        #expect(await h.engine.calls.suffix(2) == [.down, .shutdown])
        #expect(await h.system.settings.last == .some(nil))
        guard case .failed = await h.controller.status.phase else { Issue.record("Not failed"); return }
    }

    @Test
    func `cancelled stop still tears down`() async throws {
        let h = try Harness()
        try await h.start()
        let stop = Task { await h.controller.stopTunnel(reason: 1) }
        stop.cancel()
        await stop.value
        #expect(await h.engine.isShutDown)
        #expect(await h.system.settings.last == .some(nil))
    }

    @Test
    func `stop during pending apply cancels start and cannot publish active`() async throws {
        let h = try Harness(delay: 20)
        let start = Task { try await h.start() }
        await eventually { h.clock.sleeperCount == 2 }
        await h.controller.stopTunnel(reason: 17)
        await #expect(throws: TunnelError.cancelled) { try await start.value }
        #expect(await h.controller.status == .idle)
        #expect(await h.engine.calls.isEmpty)
        await eventually { h.clock.sleeperCount == 0 }
    }

    @Test
    func `caller cancellation during apply fails and clears settings`() async throws {
        let h = try Harness(delay: 20)
        let start = Task { try await h.start() }
        await eventually { h.clock.sleeperCount == 2 }
        start.cancel()
        await #expect(throws: TunnelError.cancelled) { try await start.value }
        #expect(await h.system.settings.last == .some(nil))
        await eventually { h.clock.sleeperCount == 0 }
    }

    @Test
    func `a reassert timer that had already ended does not end the reassertion that replaced it`() async throws {
        let h = try Harness()
        try await h.start()
        await h.controller.sleep()
        h.clock.advance(10)
        try await h.controller.wake()
        await eventually { h.clock.sleeperCount == 1 }
        h.clock.holdWakes()
        h.clock.advance(90)
        #expect(h.clock.heldWakes == 1)
        await h.controller.sleep()
        h.clock.advance(10)
        try await h.controller.wake()
        h.clock.releaseWakes()
        for _ in 0 ..< 1000 {
            await Task.yield()
        }
        #expect(await h.system.reasserting)
        h.clock.advance(90)
        await eventually { await !h.system.reasserting }
        await h.controller.stopTunnel(reason: 1)
    }

    enum Overtaking: CaseIterable { case cancelled, stopped, restarted, reloadStopped }

    /// The last thing a start does is set up its monitors; whatever arrives meanwhile must still end it.
    @Test(arguments: Overtaking.allCases)
    func `a start overtaken while its monitors are set up never reports success`(_ overtaking: Overtaking) async throws {
        let clock = TestClock()
        let system = FakeProviderSystem(clock: clock, opening: nil)
        let factory = RecordingEngineFactory()
        let profile = try GoldenFixture.profile()
        let controller = ProviderController(
            system: system, profiles: FakeProfileLoader(profile: profile), secrets: FakeSecretLoader(), resolver: FakeResolver(),
            clock: clock, platform: .iOS, engineFactory: { try factory.make($0) },
        )
        if overtaking == .reloadStopped {
            try await controller.startTunnel(profileID: profile.id)
        }
        await system.setHoldPaths()
        let reload = try ProviderCodec.encode(ProviderMessage.reload(profileID: profile.id))
        let first = Task {
            if overtaking == .reloadStopped {
                let data = await controller.handle(reload)
                let reply = try ProviderCodec.decode(ProviderReply.self, from: #require(data))
                #expect(reply == .error(.cancelled))
            } else {
                await #expect(throws: TunnelError.cancelled) { try await controller.startTunnel(profileID: profile.id) }
            }
        }
        await eventually { await system.pathsParked == 1 }
        var newer: Task<Void, any Error>?
        switch overtaking {
        case .cancelled: first.cancel()
        case .stopped, .reloadStopped: newer = Task<Void, any Error> { await controller.stopTunnel(reason: 1) }
        case .restarted: newer = Task<Void, any Error> { try await controller.startTunnel(profileID: profile.id) }
        }
        // The newer request has arrived once it is queued behind the start; let it get there.
        try await Task.sleep(for: .milliseconds(200))
        await system.releasePaths()
        try await first.value
        try await newer?.value
        let overtaken = try #require(factory.engines.last)
        if overtaking == .restarted {
            #expect(factory.engines.count == 2)
            #expect(await factory.engines[0].isShutDown)
            #expect(await !overtaken.isShutDown)
            guard case .active = await controller.status.phase else { Issue.record("The newer start did not survive"); return }
            await controller.stopTunnel(reason: 1)
        } else {
            #expect(await overtaken.isShutDown)
            #expect(await system.settings.last == .some(nil))
        }
        if overtaking == .stopped || overtaking == .reloadStopped {
            #expect(await controller.status == .idle)
        }
    }

    @Test(arguments: [0.0, 5, 5.001, 60, 130, 200])
    func `sleep never downs and continuous sleep delta controls handshake`(_ seconds: Double) async throws {
        let h = try Harness()
        try await h.start(); await h.handshake()
        await h.controller.sleep()
        #expect(await !h.engine.calls.contains(.down))
        h.clock.advance(seconds)
        try await h.controller.wake()
        #expect(await h.engine.calls.contains(.forceHandshake) == (seconds > 5))
        #expect(await h.engine.calls.contains(.bumpSockets(v4: nil, v6: nil)))
        #expect(await h.system.reasserting == (seconds > 5))
        await h.handshake()
        #expect(await !h.system.reasserting)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test(arguments: [100.0, 110, 110.001, 120])
    func `wake forces a handshake only beyond 110 seconds of age`(_ age: Double) async throws {
        let h = try Harness()
        try await h.start(); await h.handshake(age: age)
        await h.controller.sleep()
        try await h.controller.wake()
        #expect(await h.engine.calls.contains(.forceHandshake) == (age > 110))
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `aged handshake plus sleep and responder handshake reassert until completion`() async throws {
        let h = try Harness()
        try await h.start(); await h.handshake(age: 100)
        await h.controller.sleep(); h.clock.advance(100)
        try await h.controller.wake()
        #expect(await h.system.reasserting)
        guard case .reasserting(_, .wake) = await h.controller.status.phase else { Issue.record("Not reasserting"); return }
        await h.handshake()
        #expect(await !h.system.reasserting)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `without a network nothing runs on a timer, and recovery resolves the endpoints and asks for a handshake`() async throws {
        let h = try Harness()
        try await h.start()
        try await h.controller.pathChanged(ProviderPath(satisfied: true, interfaceIndex: 4))
        await h.handshake()
        try await h.controller.pathChanged(ProviderPath(satisfied: false))
        // The interface may be gone, so the sockets are bound to none meanwhile.
        #expect(await h.engine.calls.last == .bumpSockets(v4: nil, v6: nil))
        await eventually { h.clock.sleeperCount == 0 }
        h.clock.advance(3600)
        #expect(await h.resolver.queries == [nil, 4])
        try await h.controller.pathChanged(ProviderPath(satisfied: true, interfaceIndex: 7))
        #expect(await h.resolver.queries == [nil, 4, 7])
        #expect(await h.engine.calls.suffix(3) == [.updateEndpoints(count: 1), .bumpSockets(v4: 7, v6: 7), .forceHandshake])
        #expect(await h.system.settings.compactMap(\.self).count == 1)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `an idle tunnel runs no timer and samples only when asked`() async throws {
        let h = try Harness()
        try await h.start()
        #expect(h.clock.sleeperCount == 0)
        h.clock.advance(3600)
        #expect(await !h.engine.calls.contains(.statistics))
        let reply = try await #require(h.controller.handle(ProviderCodec.encode(ProviderMessage.statistics)))
        guard case .statistics = try ProviderCodec.decode(ProviderReply.self, from: reply) else { Issue.record("No sample"); return }
        #expect(await h.engine.calls.filter { $0 == .statistics }.count == 1)
        #expect(h.clock.sleeperCount == 0)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `twenty start stop cycles release timers and engine streams`() async throws {
        let clock = TestClock()
        let profile = try GoldenFixture.profile()
        let system = FakeProviderSystem(clock: clock, opening: nil)
        let factory = RecordingEngineFactory()
        let controller = ProviderController(
            system: system, profiles: FakeProfileLoader(profile: profile), secrets: FakeSecretLoader(), resolver: FakeResolver(),
            clock: clock, platform: .iOS, engineFactory: { try factory.make($0) },
        )
        for _ in 0 ..< 20 {
            try await controller.startTunnel(profileID: profile.id)
            await controller.stopTunnel(reason: 1)
            #expect(await controller.status == .idle)
            await eventually { clock.sleeperCount == 0 }
        }
        #expect(factory.engines.count == 20)
        for engine in factory.engines {
            #expect(await engine.isShutDown)
            #expect(await engine.calls.suffix(2) == [.down, .shutdown])
        }
    }

    @Test
    func `lifecycle events are noops during preparation`() async throws {
        let h = try Harness(delay: 20)
        let start = Task { try await h.start() }
        await eventually { h.clock.sleeperCount == 2 }
        await h.controller.sleep(); try await h.controller.wake()
        try await h.controller.pathChanged(ProviderPath(satisfied: true, interfaceIndex: 7))
        #expect(await h.engine.calls.isEmpty)
        #expect(await h.resolver.queries == [nil])
        await h.controller.stopTunnel(reason: 1)
        await #expect(throws: TunnelError.cancelled) { try await start.value }
    }
}
