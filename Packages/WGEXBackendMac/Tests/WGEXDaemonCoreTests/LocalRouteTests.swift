// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonDiagnostics
import WGEXDaemonProtocol

/// The scoped /1 halves on en0 also catch the router's own address, so once its ARP entry is gone the router is looked up
/// through the router. A scoped, link-level route for the local network keeps that lookup on the link.
@Suite(.timeLimit(.minutes(1)))
private struct LocalRouteTests {
    /// en0's network in `ModelStack`, and the route macOS itself holds for it: unscoped and unmarked.
    private static let network = "192.0.2.0"
    private static let ours = "192.0.2.0/24@4"
    private static let system = "192.0.2.0/24@0"
    private static let halves: Set<String> = ["192.0.2.1/host@4", "0.0.0.0/1@4", "128.0.0.0/1@4"]
    /// UP | STATIC | CLONING | PROTO2 | IFSCOPE, without GATEWAY.
    private static let flags: UInt32 = 0x1004901

    private static func key(_ entry: DarwinRouteKernelModel.Entry) -> String {
        let address = (try? IPAddressRange(validatingBytes: entry.destination, prefixLength: entry.destination.count * 8))?.address
        return "\(address ?? "?")/\(entry.prefix.map(String.init) ?? "host")@\(entry.scope)"
    }

    private static func scoped(_ stack: ModelStack) -> Set<String> {
        Set(stack.model.owned.filter { $0.scope == 4 }.map(key))
    }

    private static func seedSystemRoute(_ stack: ModelStack) throws {
        try stack.model.seed(network, prefix: 24, scope: 0, index: 4, flags: 0x101, gateway: "192.0.2.10")
    }

    private static func underlay(lan: [String] = ["192.0.2.0/24"], router: String = "192.0.2.254") throws -> UnderlaySnapshot {
        try UnderlaySnapshot(
            v4: 4, v6: nil, resolvers: ["192.0.2.53"], interfaceNames: ["en0"], interfaceV4Name: "en0",
            lanSubnets: lan.map(IPAddressRange.init), ipv4Router: router,
        )
    }

    /// A stack on the local network with macOS's own route to it, and a tunnel with these AllowedIPs.
    private static func stack(allowedIPs: [String] = ["0.0.0.0/0"]) async throws -> ModelStack {
        let stack = try await ModelStack(diagnostics: DaemonDiagnosticsAdapter())
        try seedSystemRoute(stack)
        try await stack.controller.pathChanged(underlay(), satisfied: true)
        var profile = stack.host.profile
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        profile.peers[0].allowedIPs = try allowedIPs.map(IPAddressRange.init)
        profile.protection.ipv6Policy = .blockOutside
        _ = try await stack.host.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        return stack
    }

    private static func started(_ stack: ModelStack) async throws -> Generation {
        let generation = try await stack.start()
        await stack.host.handshake(generation, on: stack.controller)
        #expect(await stack.controller.status.phase == .active(generation))
        return generation
    }

    private static func stop(_ stack: ModelStack) async throws {
        try await stack.controller.stop(profileID: stack.host.profile.id, connectionUID: ControllerHarness.uid)
        await stack.controller.cancelBackgroundWork()
    }

    private static func lines(_ stack: ModelStack) async throws -> [String] {
        try await stack.diagnostics.logs(since: nil, limit: 512, visibleProfileIDs: [stack.host.profile.id]).map(\.message)
            .filter { $0.contains("route to the local network") }
    }

    @Test(arguments: [
        (["192.0.2.0/24"], "192.0.2.0/24"),
        (["192.0.0.0/16", "192.0.2.0/24", "192.0.2.128/25"], "192.0.2.128/25"),
        (["192.0.0.0/8"], "192.0.0.0/16"),
        (["192.0.2.254/31"], "192.0.2.254/31"),
        (["192.0.2.254/32", "192.0.2.0/24"], nil),
        (["198.51.100.0/24", "2001:db8::/64"], nil),
        ([], nil),
    ] as [([String], String?)])
    func `the local network is the most specific IPv4 subnet around the router, no wider than a /16`(
        subnets: [String], expected: String?,
    ) throws {
        let ranges = try subnets.map(IPAddressRange.init)
        #expect(OwnedCanaryRoute.localNetwork(router: "192.0.2.254", subnets: ranges) == expected)
    }

    @Test
    func `the local route exists only beside the IPv4 halves`() throws {
        let canary = try OwnedCanaryRoute(identity: TunnelIdentity(name: "en0", interfaceIndex: 4), router: "192.0.2.254")
        #expect(canary.withLocalNetwork("192.0.2.0/24") == canary)
        let both = canary.withPortRoutes(true).withLocalNetwork("192.0.2.0/24")
        let route = try #require(both.localRoute)
        #expect(both.routes == [canary.route] + both.scopedHalves + [route])
        #expect(both.router(for: route) == nil)
        #expect(both.withPortRoutes(false) == canary)
        #expect(try JSONDecoder().decode(OwnedCanaryRoute.self, from: JSONEncoder().encode(both)) == both)
    }

    @Test
    func `the local route is a scoped link-level route, and only a caller that says so may build it`() throws {
        let route = RouteSpec(destination: Self.network, prefixLength: 24, interfaceName: "en0")
        func build(_ route: RouteSpec, local: Bool, gateway: String? = nil) throws -> RouteMessage {
            try RouteMessageCodec.parse(RouteMessageCodec.build(
                .add, route: route, index: 4, sequence: 1, pid: 1, gateway: gateway, localNetwork: local,
            ))
        }
        let message = try build(route, local: true)
        #expect(message.flags == Self.flags && message.index == 4)
        #expect(message.addresses.keys.sorted() == [0, 1, 2])
        let gateway = try #require(message.addresses[1])
        #expect(Array(gateway.prefix(4)) == [8, 18, 4, 0])
        let mask = try #require(message.addresses[2])
        #expect(RouteMessageCodec.maskBytes(mask, ipv6: false) == [255, 255, 255, 0])
        #expect(try build(route, local: false).flags == 0x4801)
        #expect(throws: DaemonFailure.routeInvalidRoute) { try build(route, local: true, gateway: "192.0.2.254") }
        for (destination, prefix) in [(Self.network, UInt8(32)), ("10.0.0.0", 8), ("2001:db8::", 24)] {
            let other = RouteSpec(destination: destination, prefixLength: prefix, interfaceName: "en0")
            #expect(throws: DaemonFailure.routeInvalidRoute) { try build(other, local: true) }
        }
    }

    /// The system's unscoped route answers a scoped question for the same key: it is not ours and not foreign.
    @Test
    func `a full tunnel adds its local route beside the system's, and stop removes ours alone, before the halves`() async throws {
        let stack = try await Self.stack()
        _ = try await Self.started(stack)
        #expect(Self.scoped(stack) == Self.halves.union([Self.ours]))
        #expect(stack.model.owned.first { Self.key($0) == Self.ours }?.flags == Self.flags)
        let resources = try #require(stack.journal.snapshot().resources.first)
        #expect(resources.canaryRoute?.localNetwork == "192.0.2.0/24")
        let underlay = try #require(resources.canaryRoute?.routes)
        #expect(Array(resources.routes.prefix(underlay.count)) == underlay)
        #expect(stack.journal.snapshot().schemaVersion == 4)

        let before = stack.model.requests.count
        try await Self.stop(stack)
        #expect(stack.model.owned.isEmpty)
        #expect(stack.model.entries.map(Self.key) == [Self.system])
        let deleted = stack.model.requests.dropFirst(before).filter { $0.type == RouteOperation.delete.rawValue }.map {
            ($0.addresses[0].flatMap(RouteMessageCodec.address)?.address ?? "?", $0.index)
        }
        let local = try #require(deleted.firstIndex { $0.0 == Self.network })
        let tunnel = try #require(deleted.lastIndex { $0.1 != 4 })
        let half = try #require(deleted.firstIndex { $0.0 == "0.0.0.0" && $0.1 == 4 })
        #expect(tunnel < local && local < half)
        #expect(deleted.last?.0 == "192.0.2.1")
    }

    @Test
    func `a split tunnel without the halves owns no local route`() async throws {
        let stack = try await Self.stack(allowedIPs: ["10.77.0.0/24"])
        _ = try await Self.started(stack)
        #expect(Self.scoped(stack) == ["192.0.2.1/host@4"])
        #expect(stack.journal.snapshot().schemaVersion == 2)
        try await Self.stop(stack)
    }

    @Test
    func `a marked local route left behind is adopted and removed on stop`() async throws {
        let stack = try await Self.stack()
        try stack.model.seed(Self.network, prefix: 24, scope: 4, index: 4, flags: Self.flags, gateway: "192.0.2.10")
        _ = try await Self.started(stack)
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.localNetwork == "192.0.2.0/24")
        let adds = stack.model.requests.filter {
            $0.type == RouteOperation.add.rawValue && $0.addresses[0].flatMap(RouteMessageCodec.address)?.address == Self.network
        }
        #expect(adds.isEmpty)
        #expect(try await Self.lines(stack).isEmpty)
        try await Self.stop(stack)
        #expect(stack.model.entries.map(Self.key) == [Self.system])
    }

    /// A route the system holds there with its own scope does the same job; one it refuses leaves the tunnel as it was.
    @Test(arguments: [true, false])
    func `a local route the system does not take leaves the record, and the start succeeds`(systemHolds: Bool) async throws {
        let stack = try await Self.stack()
        if systemHolds {
            try stack.model.seed(Self.network, prefix: 24, scope: 4, index: 4, flags: 0x1000101, gateway: "192.0.2.10")
        } else {
            try stack.model.failAdds(of: Self.network, error: ENETUNREACH, scoped: true)
        }
        _ = try await Self.started(stack)
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.localNetwork == nil)
        #expect(stack.journal.snapshot().schemaVersion == 2)
        #expect(Self.scoped(stack) == Self.halves)
        // Another route change tries again, stays active and says nothing more. The system's own route is nothing to report.
        try await stack.controller.networkChanged(trigger: .route)
        #expect(try await Self.lines(stack).count == (systemHolds ? 0 : 1))
        try await Self.stop(stack)
        #expect(stack.model.entries.filter { $0.scope == 4 }.count == (systemHolds ? 1 : 0))
    }

    @Test
    func `another local network replaces the local route`() async throws {
        let stack = try await Self.stack()
        _ = try await Self.started(stack)
        try await stack.controller.pathChanged(Self.underlay(lan: ["192.0.2.128/25"]), satisfied: true)
        #expect(Self.scoped(stack) == Self.halves.union(["192.0.2.128/25@4"]))
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.localNetwork == "192.0.2.128/25")
        try await Self.stop(stack)
        #expect(stack.model.owned.isEmpty)
    }

    /// With the primary scope a lookup for the tunnel's own range returns our scoped route instead of the system's.
    @Test
    func `a tunnel range that is exactly the local subnet stays left out at a network change`() async throws {
        let stack = try await Self.stack(allowedIPs: ["0.0.0.0/0", "192.0.2.0/24"])
        stack.model.setPrimaryScope(4)
        let generation = try await Self.started(stack)
        #expect(await stack.controller.status.localNetworkOverlaps == ["192.0.2.0/24"])
        #expect(Self.scoped(stack).contains(Self.ours))
        try await stack.controller.pathChanged(Self.underlay(), satisfied: true)
        try await stack.controller.networkChanged(trigger: .route)
        #expect(await stack.controller.status.localNetworkOverlaps == ["192.0.2.0/24"])
        #expect(stack.model.owned.allSatisfy { Self.key($0) != Self.system })
        #expect(await stack.controller.status.phase != .idle)
        #expect(stack.journal.snapshot().generation == generation)
        try await Self.stop(stack)
    }
}

/// Every step that puts the local route back, or takes a refused one out of the record.
extension LocalRouteTests {
    private enum Sign: CaseIterable { case routeChange, samePath, periodicCheck, handshake }

    /// Sleeps long enough that the wake asks every server again, so the tunnel is reasserting.
    private static func wake(_ stack: ModelStack) async throws {
        try await stack.controller.powerChanged(.sleep)
        stack.host.clock.advance(.seconds(6))
        try await stack.controller.powerChanged(.wake)
    }

    /// The kernel removes the route when the interface goes down, and the record has not changed.
    @Test(arguments: Sign.allCases)
    private func `a local route the kernel removed is added again`(sign: Sign) async throws {
        let stack = try await Self.stack()
        let generation = try await Self.started(stack)
        let record = stack.journal.snapshot().resources
        if sign == .handshake {
            try await Self.wake(stack)
            #expect(await stack.controller.status.phase == .reasserting(generation, reason: .wake))
        }
        try stack.model.drop(Self.network)
        try Self.seedSystemRoute(stack)
        #expect(Self.scoped(stack) == Self.halves)
        switch sign {
        case .routeChange: try await stack.controller.networkChanged(trigger: .route)
        case .samePath: try await stack.controller.pathChanged(Self.underlay(), satisfied: true)
        case .periodicCheck:
            stack.host.clock.advance(.seconds(60))
            try await stack.controller.tick()
        case .handshake: await stack.host.handshake(generation, on: stack.controller)
        }
        #expect(Self.scoped(stack) == Self.halves.union([Self.ours]))
        #expect(stack.journal.snapshot().resources.first?.canaryRoute == record.first?.canaryRoute)
        #expect(await stack.controller.status.phase == .active(generation))
        try await Self.stop(stack)
    }

    private enum Repair: CaseIterable { case routeChange, wake }

    /// The install swallows a refusal of the local route: only the step before the check can take a route the system now
    /// refuses out of the record, which the check needs.
    @Test(arguments: Repair.allCases)
    private func `a local route the kernel removed and now refuses leaves the record`(repair: Repair) async throws {
        let stack = try await Self.stack()
        let generation = try await Self.started(stack)
        try stack.model.drop(Self.network)
        try Self.seedSystemRoute(stack)
        try stack.model.failAdds(of: Self.network, error: ENETUNREACH, scoped: true)
        switch repair {
        case .routeChange: try await stack.controller.networkChanged(trigger: .route)
        case .wake: try await Self.wake(stack)
        }
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.localNetwork == nil)
        let phase: TunnelPhase = repair == .wake ? .reasserting(generation, reason: .wake) : .active(generation)
        #expect(await stack.controller.status.phase == phase)
        #expect(try await Self.lines(stack).count == 1)
        try await Self.stop(stack)
    }

    /// The kernel drops the route in the middle of the repair, when the install looks for it, and refuses it from then on.
    @Test(arguments: Repair.allCases)
    private func `a local route lost during the repair does not fail the check`(repair: Repair) async throws {
        let stack = try await Self.stack()
        let generation = try await Self.started(stack)
        try stack.model.refuseAtNextLookup(of: Self.network)
        switch repair {
        case .routeChange: try await stack.controller.networkChanged(trigger: .route)
        case .wake: try await Self.wake(stack)
        }
        #expect(Self.scoped(stack) == Self.halves)
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.localNetwork == nil)
        let phase: TunnelPhase = repair == .wake ? .reasserting(generation, reason: .wake) : .active(generation)
        #expect(await stack.controller.status.phase == phase)
        try await Self.stop(stack)
    }

    /// The periodic retry after a failed repair goes on when the kernel drops and refuses the local route in the middle of it.
    @Test
    private func `a local route lost during the retry does not fail it`() async throws {
        let stack = try await Self.stack()
        let generation = try await Self.started(stack)
        try stack.model.drop("0.0.0.0")
        try stack.model.failAdds(of: "0.0.0.0", error: ENETUNREACH, scoped: true)
        await #expect(throws: (any Error).self) { try await stack.controller.networkChanged(trigger: .route) }
        #expect(await stack.controller.maintenanceState.retryAt != nil)
        try stack.model.failAdds(of: "0.0.0.0", error: nil)
        try stack.model.refuseAtNextLookup(of: Self.network)
        stack.host.clock.advance(.seconds(5))
        try await stack.controller.tick()
        #expect(await stack.controller.status.phase == .active(generation))
        #expect(await stack.controller.maintenanceState.retryAt == nil)
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.localNetwork == nil)
        #expect(Self.scoped(stack) == Self.halves)
        try await Self.stop(stack)
    }

    /// The server is looked up again after a network change, and that lookup needs the router: the route for the new network
    /// is in place before it, and stays when the lookup fails.
    @Test
    private func `a network change brings the local route up to date before the server is looked up`() async throws {
        let stack = try await Self.stack()
        // No handshake: the change has to look the server up again, and no earlier answer is remembered.
        _ = try await stack.start()
        stack.host.trace.fail(at: "resolver.resolve", repeating: true)
        await #expect(throws: (any Error).self) {
            try await stack.controller.pathChanged(Self.underlay(lan: ["192.0.2.128/25"]), satisfied: true)
        }
        #expect(Self.scoped(stack) == Self.halves.union(["192.0.2.128/25@4"]))
        stack.host.trace.fail(at: nil)
        try await Self.stop(stack)
    }

    /// A server that moves under the tunnel's own ranges brings the halves, and with them the local route.
    @Test
    private func `a tunnel that gains the halves at an endpoint refresh gains its local route`() async throws {
        let stack = try await Self.stack(allowedIPs: ["10.77.0.0/24", "203.0.113.0/24"])
        let generation = try await stack.start()
        #expect(Self.scoped(stack) == ["192.0.2.1/host@4"])
        await stack.host.ports.setAnswers(["203.0.113.7"])
        try await stack.controller.refreshEndpoints(generation: generation)
        #expect(Self.scoped(stack) == Self.halves.union([Self.ours]))
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.localNetwork == "192.0.2.0/24")
        try await Self.stop(stack)
    }

    /// Closing a sign-in window installs the whole record before the local route is looked at again.
    @Test
    private func `a local route refused when a sign-in window closes does not fail the close`() async throws {
        let stack = try await Self.stack()
        let generation = try await Self.started(stack)
        try await stack.controller.openCaptiveWindow(seconds: 30, connectionUID: ControllerHarness.uid)
        #expect(stack.model.owned.isEmpty)
        try stack.model.failAdds(of: Self.network, error: ENETUNREACH, scoped: true)
        try await stack.controller.closeCaptiveWindow()
        #expect(await stack.controller.status.phase == .active(generation))
        #expect(Self.scoped(stack) == Self.halves)
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.localNetwork == nil)
        #expect(try await Self.lines(stack).count == 1)
        try await Self.stop(stack)
    }
}

/// The journal and the local route: what a released build wrote still opens and is cleaned up, and only a record that holds
/// a local network is one it must refuse.
@Suite(.timeLimit(.minutes(1)))
private struct LocalRouteJournalTests {
    /// As version 2026.12.0 writes them: versions two and three, with no `localNetwork`.
    @Test(arguments: [2, 3])
    func `a journal of a released build opens at its version`(version: Int) throws {
        let harness = try ControllerHarness()
        let ipv6 = version == 3 ? #","ipv6Router":"fe80::1""# : ""
        let stored = #"""
        {"schemaVersion":\#(version),"generation":1,"journalSequence":4,"pendingSecretDeletions":[],"entries":[],
        "lastGoodAddresses":{},"pfPolicy":{"disconnected":{}},
        "settings":{"lockdown":false,"allowLAN":true,"captiveWindowSeconds":300,"notifications":true},
        "resources":[{"generation":1,"attemptedSteps":[],"addresses":[],"routeFlags":16384,"routes":[],
        "canaryRoute":{"identity":{"name":"en0","interfaceIndex":4},"router":"192.0.2.254","portRoutes":true\#(ipv6)}}]}
        """#
        try harness.directory.replace("journal.json", with: Data(stored.utf8))
        try harness.directory.truncate("journal.log", to: 0, durable: true)
        let journal = try DaemonJournal(directory: harness.directory)
        let canary = try #require(journal.snapshot().resources.first?.canaryRoute)
        #expect(canary.localNetwork == nil && canary.localRoute == nil && canary.portRoutes)
        #expect(journal.snapshot().schemaVersion == version)
    }

    @Test
    func `a local network raises the journal to version four for as long as it is held`() throws {
        let harness = try ControllerHarness()
        let generation = try harness.journal.allocate(intent: nil)
        var resource = GenerationResources(generation: generation)
        resource.canaryRoute = try OwnedCanaryRoute(identity: TunnelIdentity(name: "en0", interfaceIndex: 4), router: "192.0.2.254")
            .withPortRoutes(true)
        try harness.journal.mutate(generation: generation) { $0.resources = [resource] }
        #expect(harness.journal.snapshot().schemaVersion == 2)
        resource.canaryRoute = resource.canaryRoute?.withLocalNetwork("192.0.2.0/24")
        try harness.journal.mutate(generation: generation) { $0.resources = [resource] }
        #expect(try DaemonJournal(directory: harness.directory).snapshot().schemaVersion == 4)
        #expect(try DaemonJournal(directory: harness.directory).snapshot() == harness.journal.snapshot())
        _ = try harness.journal.allocate(intent: nil)
        let stored = try #require(try harness.directory.read("journal.json"))
        #expect(try JSONDecoder().decode(DaemonJournalDocument.self, from: stored).schemaVersion == 4)
        #expect(try DaemonJournal(directory: harness.directory).snapshot().resources == [resource])
        try harness.journal.mutate(generation: nil) { $0.resources = [] }
        #expect(harness.journal.snapshot().schemaVersion == 2)
    }

    /// Without a local subnet the record is what a released build writes. The next start of this build records the network.
    /// With one (`held`), a crash leaves a version four record, and its route goes with the others.
    @Test(arguments: [false, true])
    func `a crash is cleaned up, and a later start records the local network`(held: Bool) async throws {
        let stack = try await ModelStack()
        try stack.model.seed("192.0.2.0", prefix: 24, scope: 0, index: 4, flags: 0x101, gateway: "192.0.2.10")
        let network = try UnderlaySnapshot(
            v4: 4, v6: nil, resolvers: ["192.0.2.53"], interfaceNames: ["en0"], interfaceV4Name: "en0",
            lanSubnets: [IPAddressRange("192.0.2.0/24")], ipv4Router: "192.0.2.254",
        )
        if held {
            try await stack.controller.pathChanged(network, satisfied: true)
        }
        var profile = stack.host.profile
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        profile.peers[0].allowedIPs = try [IPAddressRange("0.0.0.0/0")]
        profile.protection.ipv6Policy = .blockOutside
        _ = try await stack.host.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        _ = try await stack.start()
        #expect(stack.journal.snapshot().schemaVersion == (held ? 4 : 2))
        await stack.controller.cancelBackgroundWork()

        // The restarted daemon removes what the crash left and brings the tunnel up again, without a local subnet.
        let replacement = try stack.replacement()
        try await replacement.reconcileAtStartup()
        #expect(!stack.model.owned.contains { $0.destination == [192, 0, 2, 0] })
        #expect(stack.model.entries.contains { $0.scope == 0 && $0.destination == [192, 0, 2, 0] })
        #expect(try DaemonJournal(directory: StateDirectory(root: stack.host.root)).snapshot().schemaVersion == 2)
        try await replacement.pathChanged(network, satisfied: true)
        let restarted = try DaemonJournal(directory: StateDirectory(root: stack.host.root)).snapshot()
        #expect(restarted.schemaVersion == 4)
        #expect(restarted.resources.last?.canaryRoute?.localNetwork == "192.0.2.0/24")
        try await replacement.stop(profileID: stack.host.profile.id, connectionUID: ControllerHarness.uid)
        #expect(stack.model.owned.isEmpty)
        await replacement.cancelBackgroundWork()
    }
}
