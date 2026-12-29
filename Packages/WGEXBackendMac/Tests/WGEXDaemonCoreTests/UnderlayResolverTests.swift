// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol
import WGEXEngineInterface

private struct UnderlayResolverTests {
    @Test(arguments: [false, true])
    func `engine bridge receives both bindings and primary resolvers and interleaves RFC8305 candidates`(ipv6: Bool) async throws {
        let engine =
            FakeEngineResolver(response: Data(
                #"{"a":["192.0.2.1","192.0.2.2","192.0.2.1"],"aaaa":["2001:db8::1","2001:db8::2"],"ttl":60}"#
                    .utf8,
            ))
        let resolver = UnderlayResolver(engine: engine)
        let underlay = UnderlaySnapshot(v4: 4, v6: ipv6 ? 6 : nil, resolvers: ["192.0.2.53"], interfaceNames: ["en0"])
        let addresses = try await resolver.resolve(host: "peer.example.test", underlay: underlay)
        #expect(addresses == (ipv6 ? ["2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"] : [
            "192.0.2.1",
            "2001:db8::1",
            "192.0.2.2",
            "2001:db8::2",
        ]))
        #expect(await engine.queries.first?.v4 == 4)
        #expect(await engine.queries.first?.v6 == (ipv6 ? 6 : nil))
        #expect(await engine.queries.first?.resolvers == ["192.0.2.53"])
    }

    @Test(arguments: [#"{"a":[],"aaaa":[],"ttl":0,"error":"nxdomain"}"#, #"{"a":["bad","192.0.2.1/32"],"ttl":60}"#, "{}", "not JSON"])
    func `invalid and failed answers never become endpoints`(response: String) async {
        let resolver = UnderlayResolver(engine: FakeEngineResolver(response: Data(response.utf8)))
        await #expect(throws: DaemonFailure.portNoAnswer) { try await resolver.resolve(
            host: "peer.example.test",
            underlay: ControllerHarness.underlay,
        ) }
        await #expect(throws: DaemonFailure.portNoAnswer) { try await resolver.resolve(host: "peer.example.test", interfaceIndex: 4) }
    }

    @Test
    func `a lookup that ends after an invalidation leaves a full cache alone`() async throws {
        let engine = HeldEngineResolver(held: "old.example.test")
        let resolver = UnderlayResolver(engine: engine, clock: HostClock())
        let underlay = ControllerHarness.underlay
        let (parked, sink) = AsyncStream<Void>.makeStream()
        await engine.onParked { sink.yield(()) }
        let old = Task { try await resolver.resolve(host: "old.example.test", underlay: underlay) }
        defer { engine.parking.release() }
        for await _ in parked {
            break
        }
        await resolver.invalidate()
        for index in 0 ..< 128 {
            _ = try await resolver.resolve(host: "peer\(index).example.test", underlay: underlay)
        }
        engine.parking.release()
        _ = try await old.value
        _ = try await resolver.resolve(host: "peer0.example.test", underlay: underlay)
        #expect(await engine.count == 129)
        _ = try await resolver.resolve(host: "old.example.test", underlay: underlay)
        #expect(await engine.count == 130)
    }

    @Test
    func `a lookup through the tunnel binds to the tunnel and asks only the tunnel's servers, never the underlay's`() async throws {
        let engine = FakeEngineResolver(response: Data(#"{"a":["198.51.100.7"],"aaaa":[],"ttl":60}"#.utf8))
        let resolver = UnderlayResolver(engine: engine)
        let addresses = try await resolver.resolve(host: "excluded.example.test", throughTunnel: 11, servers: ["10.77.0.1"])
        #expect(addresses == ["198.51.100.7"])
        let query = try #require(await engine.queries.first)
        #expect(query.v4 == 11 && query.v6 == 11 && query.resolvers == ["10.77.0.1"])
        // No tunnel, no tunnel servers or a scoped (physical) server address: no query at all.
        for (index, servers) in [(UInt32(0), ["10.77.0.1"]), (11, []), (11, ["192.0.2.53%en0"]), (11, ["10.77.0.0/24"])] {
            await #expect(throws: DaemonFailure.portNoAnswer) {
                try await resolver.resolve(host: "excluded.example.test", throughTunnel: index, servers: servers)
            }
        }
        #expect(await engine.queries.count == 1)
    }

    @Test
    func `last known good is journalled only after handshake and is tried on resolver failure`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let generation = try await harness.start()
        #expect(harness.journal.snapshot().lastGoodAddresses.isEmpty)
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: generation)
        #expect(harness.journal.snapshot().lastGoodAddresses["peer.example.test"] == ["2001:db8::1"])
        harness.trace.fail(at: "resolver.resolve")
        try await harness.controller.refreshEndpoints(generation: generation)
        #expect(await harness.controller.selectedEndpoints[peer]?.host == "2001:db8::1")
    }

    @Test
    func `DNS64 answers remain literal IPv6 candidates with no IPv4 synthesis`() async throws {
        let engine = FakeEngineResolver(response: Data(#"{"a":[],"aaaa":["64:ff9b::c000:201"],"ttl":60}"#.utf8))
        let resolver = UnderlayResolver(engine: engine)
        let underlay = UnderlaySnapshot(v4: nil, v6: 6, resolvers: ["2001:db8::53"], interfaceNames: ["en1"])
        #expect(try await resolver.resolve(host: "peer.example.test", underlay: underlay) == ["64:ff9b::c000:201"])
        #expect(await engine.queries.first?.v4 == nil)
    }

    @Test
    func `resolver TTL cache is bound to the underlay and invalidated for explicit re-resolution`() async throws {
        let clock = HostClock()
        let engine = FakeEngineResolver(response: Data(#"{"a":["192.0.2.1"],"aaaa":[],"ttl":60}"#.utf8))
        let resolver = UnderlayResolver(engine: engine, clock: clock)
        _ = try await resolver.resolve(host: "peer.example.test", underlay: ControllerHarness.underlay)
        _ = try await resolver.resolve(host: "peer.example.test", underlay: ControllerHarness.underlay)
        #expect(await engine.queries.count == 1)
        clock.advance(.seconds(60))
        _ = try await resolver.resolve(host: "peer.example.test", underlay: ControllerHarness.underlay)
        #expect(await engine.queries.count == 2)
        await resolver.invalidate()
        _ = try await resolver.resolve(host: "peer.example.test", underlay: ControllerHarness.underlay)
        #expect(await engine.queries.count == 3)
        let changed = UnderlaySnapshot(v4: 8, v6: nil, resolvers: ["198.51.100.53"], interfaceNames: ["en1"])
        _ = try await resolver.resolve(host: "peer.example.test", underlay: changed)
        #expect(await engine.queries.count == 4)
    }

    /// The A query was lost, the AAAA query answered: the server may well have an IPv4 address.
    @Test
    func `an answer that lacks a failed family is incomplete and asked again next time`() async throws {
        let engine = FakeEngineResolver(response: Data(#"{"a":[],"aaaa":["2001:db8::1"],"ttl":60,"failed":["a"]}"#.utf8))
        let resolver = UnderlayResolver(engine: engine)
        let partial = UnderlayAnswer(addresses: ["2001:db8::1"], complete: false)
        for count in 1 ... 2 {
            #expect(try await resolver.answer(host: "peer.example.test", underlay: ControllerHarness.underlay) == partial)
            #expect(await engine.queries.count == count)
        }
        // On a network without IPv4 nothing is missing.
        let ipv6Only = UnderlaySnapshot(v4: nil, v6: 6, resolvers: ["2001:db8::53"], interfaceNames: ["en1"])
        #expect(try await resolver.answer(host: "peer.example.test", underlay: ipv6Only).complete)
    }

    @Test(arguments: [false, true])
    func `a lost IPv4 answer uses the last good address and never blames missing IPv6`(known: Bool) async throws {
        let engine = FakeEngineResolver(response: Data(#"{"a":[],"aaaa":["2001:db8::1"],"ttl":60,"failed":["a"]}"#.utf8))
        let ipv4Only = UnderlaySnapshot(
            v4: 4, v6: 6, resolvers: ["192.0.2.53"], interfaceNames: ["underlay-test"], ipv6DefaultRouteAvailable: false,
        )
        let harness = try ControllerHarness(underlay: ipv4Only, portsTransform: { ports in
            DaemonPorts(
                engineFactory: ports.engineFactory, routes: ports.routes, dns: ports.dns, policy: ports.policy,
                resolver: UnderlayResolver(engine: engine), device: ports.device, verifier: ports.verifier, reality: ports.reality,
                selfTest: ports.selfTest,
            )
        })
        try await harness.install()
        guard known else {
            await #expect(throws: DaemonFailure.startup(.resolverUnavailable)) { _ = try await harness.start() }
            #expect(await harness.controller.status.protectionNote != .ipv6Unavailable)
            return
        }
        try harness.journal.mutate(generation: nil) { $0.lastGoodAddresses["peer.example.test"] = ["192.0.2.9"] }
        _ = try await harness.start()
        #expect(await harness.controller.selectedEndpoints.values.map(\.host) == ["192.0.2.9"])
    }

    /// Only IPv6 was used so far, and nothing answers now: what is known says nothing about an IPv4 address.
    @Test
    func `a failed lookup never blames missing IPv6 on the last good addresses`() async throws {
        let ipv4Only = UnderlaySnapshot(
            v4: 4, v6: 6, resolvers: ["192.0.2.53"], interfaceNames: ["underlay-test"], ipv6DefaultRouteAvailable: false,
        )
        let harness = try ControllerHarness(underlay: ipv4Only); try await harness.install()
        try harness.journal.mutate(generation: nil) { $0.lastGoodAddresses["peer.example.test"] = ["2001:db8::1"] }
        harness.trace.fail(at: "resolver.resolve")
        await #expect(throws: DaemonFailure.startup(.resolverUnavailable)) { _ = try await harness.start() }
        #expect(await harness.controller.status.protectionNote != .ipv6Unavailable)
        await harness.controller.cancelBackgroundWork()
    }
}

/// Answers every name, and holds the first lookup of `held` until released.
private actor HeldEngineResolver: EngineResolveCalling {
    nonisolated let parking = Parking()
    private let held: String
    private var parkedOnce = false
    private var parked: @Sendable () -> Void = {}
    private(set) var count = 0

    init(held: String) {
        self.held = held
    }

    func onParked(_ action: @escaping @Sendable () -> Void) {
        parked = action
    }

    func resolve(host: String, v4 _: UInt32?, v6 _: UInt32?, resolvers _: [String]) async throws -> Data {
        count += 1
        if host == held, !parkedOnce {
            parkedOnce = true
            await parking.park(cancellable: false, onParked: parked)
        }
        return Data(#"{"a":["192.0.2.1"],"aaaa":["2001:db8::1"],"ttl":60}"#.utf8)
    }
}
