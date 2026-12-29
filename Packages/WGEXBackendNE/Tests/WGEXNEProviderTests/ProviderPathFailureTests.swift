// SPDX-License-Identifier: MIT

import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXEngineInterface
import WGEXNEProvider

/// Answers each resolve from a per-call script: pass, fail, park until released (ignoring cancellation), or find an
/// address for the named peers only.
private actor ScriptedResolver: ProviderEndpointResolving {
    enum Step { case pass, fail, park, only([PublicKey]), answer([PublicKey: Endpoint]) }

    private(set) var calls = 0
    private var script: [Int: Step] = [:]
    private var parked: [Int: CheckedContinuation<[PublicKey: Endpoint], any Error>] = [:]

    func script(call: Int, _ step: Step) {
        script[call] = step
    }

    func isParked(_ call: Int) -> Bool {
        parked[call] != nil
    }

    func release(call: Int, failing: Bool = false, finding endpoints: [PublicKey: Endpoint] = [:]) {
        guard let continuation = parked.removeValue(forKey: call) else { return }
        if failing {
            continuation.resume(throwing: TunnelError.backendUnavailable)
        } else {
            continuation.resume(returning: endpoints)
        }
    }

    func resolve(_: TunnelProfile, interfaceIndex _: UInt32?) async throws -> [PublicKey: Endpoint] {
        calls += 1
        let call = calls
        switch script[call] ?? .pass {
        case .pass, .only, .answer: return [:]
        case .fail: throw TunnelError.backendUnavailable
        case .park: return try await withCheckedThrowingContinuation { parked[call] = $0 }
        }
    }

    func resolveAvailable(_ profile: TunnelProfile, interfaceIndex: UInt32?) async throws -> EndpointResolution {
        let found: [PublicKey: Endpoint]
        switch script[calls + 1] {
        case let .only(keys)?:
            found = Dictionary(uniqueKeysWithValues: profile.peers.filter { keys.contains($0.publicKey) }
                .compactMap { peer in peer.endpoint.map { (peer.publicKey, $0) } })
        case let .answer(endpoints)?:
            found = endpoints
        default:
            return try await EndpointResolution(endpoints: resolve(profile, interfaceIndex: interfaceIndex))
        }
        calls += 1
        return EndpointResolution(endpoints: found, unresolved: Set(profile.peers.map(\.publicKey)).subtracting(found.keys))
    }
}

private final class LogSink: Sendable {
    private let lines = Mutex<[String]>([])
    var all: [String] {
        lines.withLock { $0 }
    }

    func record(_ line: String) {
        lines.withLock { $0.append(line) }
    }
}

private struct PathHarness {
    let clock = TestClock()
    let system: FakeProviderSystem
    let resolver = ScriptedResolver()
    let factory = RecordingEngineFactory()
    let sink = LogSink()
    let controller: ProviderController
    let profile: TunnelProfile

    init(profile: TunnelProfile? = nil) throws {
        system = FakeProviderSystem(clock: clock, opening: nil)
        self.profile = try profile ?? GoldenFixture.profile()
        let factory = factory
        let sink = sink
        controller = ProviderController(
            system: system, profiles: FakeProfileLoader(profile: self.profile), secrets: FakeSecretLoader(), resolver: resolver,
            clock: clock, platform: .iOS, engineFactory: { try factory.make($0) },
            pathFailureLog: { sink.record($0) },
        )
    }

    var engine: FakeEngine {
        factory.engines[factory.engines.count - 1]
    }

    var log: [String] {
        sink.all
    }

    func start() async throws {
        try await controller.startTunnel(profileID: profile.id)
    }

    func path(_ index: UInt32) async throws {
        try await controller.pathChanged(ProviderPath(satisfied: true, interfaceIndex: index))
    }

    func handshake() async {
        let at = clock.wallNow
        await engine.emit(.handshakeCompleted(peer: profile.peers[0].publicKey, at: at))
        await eventually { await controller.status.health.lastHandshake == at }
    }

    /// How often the engine was asked for this.
    func count(_ call: FakeEngine.Call) async -> Int {
        await engine.calls.count { $0 == call }
    }

    /// Every line the controller has logged.
    func lines() async throws -> [String] {
        let data = try await #require(controller.handle(ProviderCodec.encode(ProviderMessage.logs(since: nil))))
        guard case let .logs(lines) = try ProviderCodec.decode(ProviderReply.self, from: data) else { return [] }
        return lines
    }

    /// Waits until this many callers are queued behind the holder of the lifecycle lock.
    func queued(_ count: Int) async {
        await eventually { await controller.lifecycleWaiterCount == count }
    }

    func expectActive(sourceLocation: SourceLocation = #_sourceLocation) async {
        guard case .active = await controller.status.phase else {
            Issue.record("Not active", sourceLocation: sourceLocation); return
        }
    }
}

/// Lets tasks that are already runnable reach their next suspension; bounded, never wall-clock.
private func drain() async {
    for _ in 0 ..< 2000 {
        await Task.yield()
    }
}

private let bump7 = FakeEngine.Call.bumpSockets(v4: 7, v6: 7)
private let update = FakeEngine.Call.updateEndpoints(count: 0)

/// A path change whose resolve fails still moves the sockets (M2-03; M2-02a VERIFY LOW-3, ADV-VERIFY INFO-2).
@Suite(.timeLimit(.minutes(1)))
private struct ProviderPathFailureTests {
    @Test
    func `a failed resolve still rebinds the sockets, and the same path again retries it`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .fail)
        await #expect(throws: TunnelError.backendUnavailable) { try await h.path(7) }
        var calls = await h.engine.calls
        #expect(calls.contains(bump7))
        #expect(!calls.contains(update))
        #expect(await !h.system.reasserting)
        #expect(await h.system.cancels.isEmpty)
        await h.expectActive()
        // The identical update retries the resolve; this one succeeds, so the endpoints apply and a reassert starts.
        try await h.path(7)
        #expect(await h.resolver.calls == 3)
        calls = await h.engine.calls
        #expect(calls.filter { $0 == bump7 }.count == 2)
        #expect(calls.filter { $0 == update }.count == 1)
        #expect(await h.system.reasserting)
        // A resolved path is not resolved again for an identical update.
        try await h.path(7)
        #expect(await h.resolver.calls == 3)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `a resolve that times out still rebinds the sockets`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .park)
        let change = Task { try await h.path(7) }
        await eventually { await h.resolver.isParked(2) }
        h.clock.advance(10)
        await #expect(throws: TunnelError.timedOut) { try await change.value }
        let calls = await h.engine.calls
        #expect(calls.contains(bump7))
        #expect(!calls.contains(update))
        #expect(await !h.system.reasserting)
        await h.expectActive()
        await h.resolver.release(call: 2)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `an engine error from the rebind after a failed resolve ends the tunnel`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .fail)
        h.factory.faults.arm("bumpSockets", error: EngineError.bind)
        await #expect(throws: TunnelError.backendUnavailable) { try await h.path(7) }
        let failure = TunnelError.engine(code: -5)
        #expect(await h.controller.status.phase == .failed(failure, blockedByPolicy: false, needsSecrets: false))
        #expect(await h.system.cancels == [failure])
        #expect(await h.system.settings.last == .some(nil))
        #expect(await h.engine.isShutDown)
    }

    @Test
    func `a cancelled resolve does nothing`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .park)
        let change = Task { try await h.path(7) }
        await eventually { await h.resolver.isParked(2) }
        change.cancel()
        await #expect(throws: TunnelError.cancelled) { try await change.value }
        let calls = await h.engine.calls
        #expect(!calls.contains(bump7))
        #expect(!calls.contains(update))
        #expect(await !h.system.reasserting)
        #expect(await h.system.cancels.isEmpty)
        await h.expectActive()
        await h.resolver.release(call: 2)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `a failed resolve from before a reload does not rebind the new generation even when its path matches`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .park)
        let stale = Task { try await h.path(7) }
        await eventually { await h.resolver.isParked(2) }
        try await h.start()
        try await h.path(7)
        let engine = h.engine
        #expect(await engine.calls.filter { $0 == bump7 }.count == 1)
        await h.resolver.release(call: 2, failing: true)
        await #expect(throws: TunnelError.backendUnavailable) { try await stale.value }
        #expect(await engine.calls.filter { $0 == bump7 }.count == 1)
        #expect(await h.system.cancels.isEmpty)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `a failed resolve for a superseded path does not rebind to it`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .park)
        let first = Task { try await h.path(7) }
        await eventually { await h.resolver.isParked(2) }
        try await h.path(8)
        await h.resolver.release(call: 2, failing: true)
        await #expect(throws: TunnelError.backendUnavailable) { try await first.value }
        let calls = await h.engine.calls
        #expect(!calls.contains(bump7))
        #expect(calls.contains(.bumpSockets(v4: 8, v6: 8)))
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `a failed resolve that outlives a stop rebinds nothing`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .park)
        let change = Task { try await h.path(7) }
        await eventually { await h.resolver.isParked(2) }
        await h.controller.stopTunnel(reason: 1)
        await h.resolver.release(call: 2, failing: true)
        _ = await change.result
        #expect(await !h.engine.calls.contains(bump7))
        #expect(await h.system.cancels.isEmpty)
        #expect(await h.controller.status == .idle)
    }

    // MARK: Path stream and log (M2-02b LOW-B)

    @Test
    func `a path from the stream that fails to resolve is logged once and still rebinds`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .fail)
        await h.system.yieldPath(ProviderPath(satisfied: true, interfaceIndex: 4))
        await eventually { await h.engine.calls.contains(.bumpSockets(v4: 4, v6: 4)) }
        await h.system.yieldPath(ProviderPath(satisfied: true, interfaceIndex: 7))
        await eventually { await h.engine.calls.contains(bump7) }
        await eventually { !h.log.isEmpty }
        #expect(h.log == ["Path change not applied: endpoint resolution failed"])
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `a stop that cancels a resolve from the path stream is not logged as a failure`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .park)
        await h.system.yieldPath(ProviderPath(satisfied: true, interfaceIndex: 4))
        await eventually { await h.engine.calls.contains(.bumpSockets(v4: 4, v6: 4)) }
        await h.system.yieldPath(ProviderPath(satisfied: true, interfaceIndex: 7))
        await eventually { await h.resolver.isParked(2) }
        await h.controller.stopTunnel(reason: 1)
        await drain()
        #expect(h.log.isEmpty)
        #expect(await !h.engine.calls.contains(bump7))
        await h.resolver.release(call: 2)
    }
}

/// Guards M2-02a relies on that the shipped suite did not pin (M2-02a FIX1-VERIFY LOW-A, ADV-VERIFY LOW-1..3).
@Suite(.timeLimit(.minutes(1)))
private struct ProviderGuardPinTests {
    @Test
    func `a fatal failure forgets the connection, so a later failing start throws without a second cancel`() async throws {
        let h = try PathHarness()
        try await h.start()
        h.factory.faults.arm("up", error: EngineError.state)
        await #expect(throws: TunnelError.engine(code: -8)) { try await h.start() }
        #expect(await h.system.cancels == [.engine(code: -8)])
        h.factory.faults.arm("up", error: EngineError.state)
        await #expect(throws: TunnelError.engine(code: -8)) { try await h.start() }
        #expect(await h.system.cancels.count == 1)
        #expect(await h.system.settings.last == .some(nil))
    }

    @Test
    func `a parked path resolve from before a reload is discarded even when the new path matches`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .park)
        let stale = Task { try await h.path(7) }
        await eventually { await h.resolver.isParked(2) }
        try await h.start()
        try await h.path(7)
        let engine = h.engine
        #expect(await engine.calls.filter { $0 == bump7 }.count == 1)
        await h.resolver.release(call: 2)
        try await stale.value
        #expect(await engine.calls.filter { $0 == bump7 }.count == 1)
        #expect(await engine.calls.filter { $0 == update }.count == 1)
        #expect(await !h.factory.engines[0].calls.contains(update))
        #expect(await h.system.cancels.isEmpty)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `a newer reassert is not cut short by the older timer`() async throws {
        let h = try PathHarness()
        try await h.start()
        try await h.path(7)
        h.clock.advance(50)
        try await h.path(8)
        h.clock.advance(40)
        await drain()
        #expect(await h.system.reasserting)
        h.clock.advance(50)
        await eventually { await !h.system.reasserting }
        await h.expectActive()
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `a fatal event queued behind a lock holder does not cancel once stop was requested`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.handshake()
        await h.system.setHoldReasserting(true)
        let change = Task { try await h.path(7) }
        await eventually { await h.system.reassertingParked == 1 }
        await h.engine.emit(.engine(.deviceClosed(.tunReadError)))
        await h.queued(1)
        let stop = Task { await h.controller.stopTunnel(reason: 1) }
        await h.queued(2)
        await h.system.releaseReasserting()
        try await change.value; await stop.value
        await drain()
        #expect(await h.system.cancels.isEmpty)
        #expect(await h.controller.status == .idle)
    }
}

/// What happens after a lookup that failed, found only some endpoints, or was overtaken by another network.
@Suite(.timeLimit(.minutes(1)))
private struct ProviderPathRetryTests {
    /// Two servers with literal endpoints; the scripted resolver decides which of them can be looked up.
    private static func twoPeers() throws -> TunnelProfile {
        var profile = try GoldenFixture.profile()
        profile.peers[0].allowedIPs = try ["10.9.0.0/16"].map(IPAddressRange.init)
        try profile.peers.append(PeerConfiguration(
            publicKey: PublicKey(rawValue: Data(repeating: 4, count: 32)), allowedIPs: ["10.10.0.0/16"].map(IPAddressRange.init),
            endpoint: Endpoint("198.51.100.1:51820"),
        ))
        return profile
    }

    @Test
    func `a newer path from the stream does not wait for the lookup on the network that was left`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .park)
        await h.system.yieldPath(ProviderPath(satisfied: true, interfaceIndex: 4))
        await h.system.yieldPath(ProviderPath(satisfied: true, interfaceIndex: 7))
        await eventually { await h.resolver.isParked(2) }
        await h.system.yieldPath(ProviderPath(satisfied: true, interfaceIndex: 8))
        // No time passes: the sockets move while the first lookup is still waiting.
        await eventually { await h.count(.bumpSockets(v4: 8, v6: 8)) == 1 }
        await h.resolver.release(call: 2)
        await drain()
        #expect(await h.count(bump7) == 0)
        #expect(h.log.isEmpty)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `a failed lookup is repeated with a growing wait until it succeeds, without another path update`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .fail)
        await h.resolver.script(call: 3, .fail)
        await #expect(throws: TunnelError.backendUnavailable) { try await h.path(7) }
        h.clock.advance(2)
        await eventually { h.log.count == 1 }
        #expect(await h.resolver.calls == 3)
        // The sockets moved after the first failure; they are not rebound for each one.
        #expect(await h.count(bump7) == 1)
        h.clock.advance(3.9)
        await drain()
        #expect(await h.resolver.calls == 3)
        h.clock.advance(0.2)
        await eventually { await h.count(.forceHandshake) == 1 }
        #expect(await h.resolver.calls == 4)
        #expect(await h.count(update) == 1)
        #expect(await h.system.reasserting)
        await h.handshake()
        h.clock.advance(3600)
        await drain()
        #expect(await h.resolver.calls == 4)
        await h.controller.stopTunnel(reason: 1)
        await eventually { h.clock.sleeperCount == 0 }
    }

    @Test
    func `a silent peer and a wake repeat an owed lookup at once, and nothing is looked up during sleep`() async throws {
        let h = try PathHarness()
        try await h.start()
        await h.resolver.script(call: 2, .fail)
        await h.resolver.script(call: 3, .fail)
        await #expect(throws: TunnelError.backendUnavailable) { try await h.path(7) }
        await h.engine.emit(.txWithoutRx(since: h.clock.wallNow))
        await eventually { h.log.count == 1 }
        #expect(await h.resolver.calls == 3)
        await h.controller.sleep()
        h.clock.advance(3600)
        await drain()
        #expect(await h.resolver.calls == 3)
        try await h.controller.wake()
        await eventually { await h.count(update) == 1 }
        #expect(await h.resolver.calls == 4)
        // Nothing is owed any more, so a silent peer asks for no lookup.
        await h.engine.emit(.txWithoutRx(since: h.clock.wallNow))
        await h.handshake()
        #expect(await h.resolver.calls == 4)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `the endpoints that were found are applied, and only the missing one is applied later`() async throws {
        let profile = try Self.twoPeers()
        let keys = profile.peers.map(\.publicKey)
        let one = FakeEngine.Call.updateEndpoints(count: 1)
        let h = try PathHarness(profile: profile)
        try await h.start()
        await h.resolver.script(call: 2, .only([keys[0]]))
        await h.resolver.script(call: 3, .only([keys[0]]))
        // The retry finds the missing peer somewhere else than the profile says.
        let first = try #require(profile.peers[0].endpoint)
        let moved = try Endpoint("203.0.113.9:51820")
        await h.resolver.script(call: 4, .answer([keys[0]: first, keys[1]: moved]))
        try await h.path(7)
        #expect(await h.engine.endpointUpdates == [[keys[0]: first]])
        #expect(await h.count(one) == 1)
        #expect(await h.count(bump7) == 1)
        #expect(await h.count(.forceHandshake) == 1)
        await h.handshake()
        let incomplete = "Endpoint lookup incomplete: 1 without an address"
        h.clock.advance(2)
        // The second lookup found nothing new: the working peer keeps its session.
        await eventually { await (try? h.lines().count { $0 == incomplete }) == 2 }
        #expect(await h.count(.forceHandshake) == 1)
        await h.expectActive()
        h.clock.advance(4)
        await eventually { await h.count(.forceHandshakeWith(keys[1])) == 1 }
        #expect(await h.count(one) == 2)
        #expect(await h.count(.updateEndpoints(count: 2)) == 0)
        #expect(await h.engine.endpointUpdates == [[keys[0]: first], [keys[1]: moved]])
        // The first peer's session and the sockets are left alone, and the tunnel does not say it is reconnecting.
        #expect(await h.count(.forceHandshakeWith(keys[0])) == 0)
        #expect(await h.count(.forceHandshake) == 1)
        #expect(await h.count(bump7) == 1)
        #expect(await !h.system.reasserting)
        await h.expectActive()
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `a rebind that fails on the network that was left does not end the tunnel while the new one is looked up`() async throws {
        let bump8 = FakeEngine.Call.bumpSockets(v4: 8, v6: 8)
        let h = try PathHarness()
        try await h.start()
        try await h.path(7)
        await h.resolver.script(call: 3, .park)
        let change = Task { try await h.path(8) }
        await eventually { await h.resolver.isParked(3) }
        await h.engine.emit(.engine(.socketsBumped(ok: false)))
        await eventually { await (try? h.lines().contains("Sockets not rebound: their network was left")) == true }
        #expect(await h.system.cancels.isEmpty)
        await h.resolver.release(call: 3)
        try await change.value
        #expect(await h.count(bump8) == 1)
        // On the network the tunnel is on, sockets that cannot be bound still end it.
        await h.engine.emit(.engine(.socketsBumped(ok: false)))
        await eventually { await h.system.cancels == [.engine(code: -5)] }
    }

    @Test
    func `a rebind that fails on the network that was left while the sockets move does not end the tunnel`() async throws {
        let h = try PathHarness()
        try await h.start()
        try await h.path(7)
        await h.handshake()
        await h.system.setHoldReasserting(true)
        let change = Task { try await h.path(8) }
        await eventually { await h.system.reassertingParked == 1 }
        // The failure waits for the lock that the move holds.
        await h.engine.emit(.engine(.socketsBumped(ok: false)))
        await h.queued(1)
        await h.system.releaseReasserting()
        try await change.value
        await eventually { await (try? h.lines().contains("Sockets not rebound: their network was left")) == true }
        #expect(await h.system.cancels.isEmpty)
        #expect(await h.count(.bumpSockets(v4: 8, v6: 8)) == 1)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `a rebind that fails without a network does not end the tunnel, and the next network binds again`() async throws {
        let h = try PathHarness()
        try await h.start()
        try await h.path(7)
        try await h.controller.pathChanged(ProviderPath(satisfied: false))
        #expect(await h.count(.bumpSockets(v4: nil, v6: nil)) == 1)
        // The recorded interface is gone, so a wake does not bind to it either.
        await h.controller.sleep(); try await h.controller.wake()
        #expect(await h.count(.bumpSockets(v4: nil, v6: nil)) == 2)
        await h.engine.emit(.engine(.socketsBumped(ok: false)))
        await eventually { await (try? h.lines().contains("Sockets not rebound: no network")) == true }
        #expect(await h.system.cancels.isEmpty)
        try await h.path(7)
        #expect(await h.count(bump7) == 2)
        // With a network, sockets that cannot be bound end the tunnel as before.
        await h.engine.emit(.engine(.socketsBumped(ok: false)))
        await eventually { await h.system.cancels == [.engine(code: -5)] }
    }

    /// Starts, then leaves network 7 for 8 while the lookup on 7 (call 2) is parked. The returned task ends once it is released.
    private static func leaveDuringLookup(_ h: PathHarness) async throws -> Task<Void, any Error> {
        try await h.start(); await h.resolver.script(call: 2, .park)
        let left = Task { try await h.path(7) }
        await eventually { await h.resolver.isParked(2) }
        try await h.path(8)
        return left
    }

    @Test(arguments: [false, true])
    func `a lookup from before the tunnel left a network does nothing after it has come back`(failing: Bool) async throws {
        let h = try PathHarness(profile: Self.twoPeers())
        let peers = h.profile.peers
        let left = try await Self.leaveDuringLookup(h)
        await h.resolver.script(call: 4, .only(peers.map(\.publicKey)))
        try await h.path(7)
        await h.handshake()
        let before = await h.engine.calls
        #expect(before.contains(.updateEndpoints(count: 2)))
        try await h.resolver.release(call: 2, failing: failing, finding: [peers[0].publicKey: Endpoint("203.0.113.9:51820")])
        _ = await left.result
        // The newest endpoints stay, nothing reconnects or rebinds a second time, and no further lookup is owed.
        #expect(await h.engine.calls == before)
        #expect(await !h.system.reasserting)
        h.clock.advance(3600); await drain()
        #expect(await h.resolver.calls == 4)
        await h.controller.stopTunnel(reason: 1)
    }

    @Test
    func `an older result does not take the place of a repeated lookup`() async throws {
        let h = try PathHarness(profile: Self.twoPeers())
        let endpoints = Dictionary(uniqueKeysWithValues: h.profile.peers.compactMap { peer in peer.endpoint.map { (peer.publicKey, $0) } })
        let left = try await Self.leaveDuringLookup(h)
        await h.resolver.script(call: 4, .fail); await h.resolver.script(call: 5, .park)
        await #expect(throws: TunnelError.backendUnavailable) { try await h.path(7) }
        h.clock.advance(2)
        await eventually { await h.resolver.isParked(5) }
        let before = await h.engine.calls
        try await h.resolver.release(call: 2, finding: [h.profile.peers[0].publicKey: Endpoint("203.0.113.9:51820")])
        try await left.value
        #expect(await h.engine.calls == before)
        await h.resolver.release(call: 5, finding: endpoints)
        await eventually { await h.count(.forceHandshake) == 2 }
        #expect(await h.engine.calls.suffix(3) == [.updateEndpoints(count: 2), bump7, .forceHandshake])
        await h.controller.stopTunnel(reason: 1)
    }
}
