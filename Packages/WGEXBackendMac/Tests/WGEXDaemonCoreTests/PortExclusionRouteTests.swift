// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol

/// M08-T12 (lab EXCL-PORT, M08-T04 job): an app bound to en0 on a listed port got EHOSTUNREACH and nothing reached en0,
/// although pf passes it (ExclusionPortTests). Under the tunnel's /1 routes XNU has no route for a socket bound to en0
/// unless one is scoped to en0 (M1-05 D4), so a tunnel that lists ports owns the scoped /1 halves next to the canary.
@Suite(.timeLimit(.minutes(1)))
private struct PortExclusionRouteTests {
    private static func fullTunnel(_ stack: ModelStack, ports: [String]) async throws {
        var profile = stack.host.profile
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        profile.peers[0].allowedIPs = try ["0.0.0.0/1", "128.0.0.0/1"].map(IPAddressRange.init)
        profile.protection.ipv6Policy = .allowOutside
        profile.exclusions.ports = try ports.map(PortExclusion.init)
        _ = try await stack.host.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
    }

    private static func key(_ entry: DarwinRouteKernelModel.Entry) -> String {
        let address = (try? IPAddressRange(validatingBytes: entry.destination, prefixLength: entry.destination.count * 8))?.address
        return "\(address ?? "?")/\(entry.prefix.map(String.init) ?? "host")@\(entry.scope)"
    }

    @Test
    func `a full tunnel that lists ports gives an en0-bound socket a route to a tunnel destination, and stop removes it`() async throws {
        let stack = try await ModelStack()
        try await Self.fullTunnel(stack, ports: ["1911", "6881-6889/udp"])
        let generation = try await stack.start()
        #expect(await stack.controller.status.phase == .active(generation))
        // Fails before the fix: the bound probe had no route (the lab's EHOSTUNREACH).
        #expect(try stack.model.boundSend(to: "203.0.113.9", interfaceIndex: 4) == 0)
        #expect(try stack.model.boundSend(to: "10.77.0.1", interfaceIndex: 4) == 0)
        #expect(Set(stack.model.owned.map(Self.key)) == [
            "192.0.2.1/host@4", "0.0.0.0/1@4", "128.0.0.0/1@4", "0.0.0.0/1@0", "128.0.0.0/1@0",
        ])
        // The halves go through the physical router; unbound traffic still meets the tunnel's own /1 routes first.
        let halves = stack.model.owned.filter { $0.scope == 4 && $0.prefix == 1 }
        #expect(halves.count == 2 && halves.allSatisfy { $0.gatewayAddress == "192.0.2.254" && $0.flags & 0x1000002 == 0x1000002 })
        let journalled = try #require(stack.journal.snapshot().resources.first)
        #expect(journalled.canaryRoute?.portRoutes == true)
        #expect(Array(journalled.routes.prefix(3)) == journalled.canaryRoute?.routes)
        try await stack.controller.stop(profileID: stack.host.profile.id, connectionUID: ControllerHarness.uid)
        #expect(stack.model.owned.isEmpty)
        await stack.controller.cancelBackgroundWork()
    }

    /// M08-T22 (lab FIRST-START, route monitor seq 7): with en0 the primary interface, XNU answered the unscoped RTM_GET
    /// for the tunnel's 0.0.0.0/1 with the en0-scoped half installed just before it, and the start failed with
    /// `ownership: foreign route` at installRoutes (notOwned, backendUnavailable).
    @Test
    func `a full tunnel that lists ports starts, reconciles and stops while en0 is the primary scope`() async throws {
        let stack = try await ModelStack()
        stack.model.setPrimaryScope(4)
        try await Self.fullTunnel(stack, ports: ["1911", "6881-6889/udp"])
        let generation = try await stack.start()
        #expect(await stack.controller.status.phase == .active(generation))
        #expect(Set(stack.model.owned.map(Self.key)) == [
            "192.0.2.1/host@4", "0.0.0.0/1@4", "128.0.0.0/1@4", "0.0.0.0/1@0", "128.0.0.0/1@0",
        ])
        // The tick's reconcile re-verifies every journalled route through the same lookup.
        try await stack.controller.tick()
        #expect(await stack.controller.status.phase == .active(generation))
        try await stack.controller.stop(profileID: stack.host.profile.id, connectionUID: ControllerHarness.uid)
        #expect(stack.model.owned.isEmpty)
        await stack.controller.cancelBackgroundWork()
    }

    /// M08-T23 (review note 1): the network-change handler runs the ownership-checked install, not the tick's dump read.
    @Test
    func `a route change with both routes installed reconciles through the scoped reply and adds nothing`() async throws {
        let stack = try await ModelStack()
        stack.model.setPrimaryScope(4)
        try await Self.fullTunnel(stack, ports: ["1911"])
        let generation = try await stack.start()
        let before = stack.model.owned.map(Self.key)
        let adds = { stack.model.requests.filter { $0.type == RouteOperation.add.rawValue }.count }
        let added = adds()
        try await stack.controller.networkChanged(trigger: .route)
        #expect(await stack.controller.status.phase == .active(generation))
        #expect(adds() == added)
        #expect(stack.model.owned.map(Self.key) == before)
        await stack.controller.cancelBackgroundWork()
    }

    /// M08-T23 (review note 2): an unmarked exact unscoped entry is invisible to the dump, so behind the scoped reply it
    /// reads as absent; the add collides, the second lookup is again the scoped reply, and the install is refused.
    @Test
    func `an unmarked foreign unscoped half behind the scoped reply is refused and kept`() async throws {
        let stack = try await ModelStack()
        stack.model.setPrimaryScope(4)
        try stack.model.seed("0.0.0.0", prefix: 1, scope: 0, index: 9, flags: 0x3, gateway: "10.77.0.1")
        try await Self.fullTunnel(stack, ports: ["1911"])
        await #expect(throws: DaemonFailure.foreignRoute) { try await stack.start() }
        let foreign = stack.model.entries.filter { $0.flags & 0x4000 == 0 && Self.key($0) == "0.0.0.0/1@0" }
        #expect(foreign.count == 1 && foreign[0].index == 9 && foreign[0].gatewayAddress == "10.77.0.1")
        // The failed state names the cause, so the app says "another VPN is active" and not a generic service failure.
        guard case let .failed(error, _, _) = await stack.controller.status.phase else {
            Issue.record("the refused start did not publish a failed phase"); return
        }
        #expect(error == .anotherVPNActive)
        await stack.controller.cancelBackgroundWork()
    }

    /// M08-T23: an en0-scoped IPv6 half (RTF_IFSCOPE, as the kernel reports it) answers the unscoped lookup; the dump fallback matches ::/1
    /// and 8000::/1 exactly.
    @Test
    func `a dual full tunnel starts and stops when en0 scoped IPv6 halves answer the unscoped lookups`() async throws {
        let stack = try await ModelStack()
        stack.model.setPrimaryScope(4)
        try stack.model.seed("::", prefix: 1, scope: 4, index: 4, flags: 0x1000003, gateway: "fe80::1")
        try stack.model.seed("8000::", prefix: 1, scope: 4, index: 4, flags: 0x1000003, gateway: "fe80::1")
        var profile = stack.host.profile
        profile.interface.addresses = try ["10.77.0.2/24", "fd77::2/64"].map(IPAddressRange.init)
        profile.peers[0].allowedIPs = try ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"].map(IPAddressRange.init)
        profile.protection.ipv6Policy = .tunnel
        profile.exclusions.ports = try ["1911"].map(PortExclusion.init)
        _ = try await stack.host.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        let generation = try await stack.start()
        #expect(await stack.controller.status.phase == .active(generation))
        let unscoped = Set(stack.model.owned.filter { $0.scope == 0 }.map(Self.key))
        #expect(unscoped.isSuperset(of: ["::/1@0", "8000::/1@0", "0.0.0.0/1@0", "128.0.0.0/1@0"]))
        try await stack.controller.networkChanged(trigger: .route)
        try await stack.controller.stop(profileID: stack.host.profile.id, connectionUID: ControllerHarness.uid)
        #expect(stack.model.owned.isEmpty)
        #expect(stack.model.entries.count == 2) // the seeded scoped halves stay
        await stack.controller.cancelBackgroundWork()
    }

    /// M04-T43 (lab repro Tools/lab/repro/routed-endpoint.sh): a full tunnel with no listed ports whose
    /// endpoint is reached through the router, not on link. The engine's sockets are bound to en0, so after installRoutes
    /// its sends to the endpoint had no route (EHOSTUNREACH before pf): the first exchange went out, then nothing.
    @Test
    func `a full tunnel without ports gives the engine's en0-bound socket a route to an endpoint behind the router`() async throws {
        let stack = try await ModelStack()
        var profile = stack.host.profile
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        profile.peers[0].allowedIPs = try [IPAddressRange("0.0.0.0/0")]
        profile.protection.ipv6Policy = .blockOutside
        _ = try await stack.host.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        let generation = try await stack.start()
        #expect(await stack.controller.status.phase == .active(generation))
        // The endpoint (peer.example.test answers 198.51.100.7) is off the en0 link 192.0.2.0/24. Fails before the fix.
        #expect(try stack.model.boundSend(to: "198.51.100.7", interfaceIndex: 4) == 0)
        let scoped = Set(stack.model.owned.filter { $0.scope == 4 }.map(Self.key))
        #expect(scoped == ["192.0.2.1/host@4", "0.0.0.0/1@4", "128.0.0.0/1@4"])
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.portRoutes == true)
        try await stack.controller.stop(profileID: stack.host.profile.id, connectionUID: ControllerHarness.uid)
        #expect(stack.model.owned.isEmpty)
        await stack.controller.cancelBackgroundWork()
    }

    @Test
    func `a split tunnel that does not cover its endpoint and lists no ports owns no scoped half`() async throws {
        let stack = try await ModelStack()
        var profile = stack.host.profile
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        profile.peers[0].allowedIPs = try [IPAddressRange("10.77.0.0/24")]
        profile.protection.ipv6Policy = .allowOutside
        _ = try await stack.host.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        _ = try await stack.start()
        #expect(try stack.model.boundSend(to: "198.51.100.7", interfaceIndex: 4) == 0)
        #expect(Set(stack.model.owned.map(Self.key)) == ["192.0.2.1/host@4", "10.77.0.0/24@0"])
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.portRoutes == false)
        await stack.controller.cancelBackgroundWork()
    }

    /// M04-T43 review: an endpoint refresh adopts new resolver answers, so it recomputes the scoped halves the way the
    /// underlay change does. `answer` is the endpoint at start, `moved` the re-resolved one.
    private static func refreshed(
        _ stack: ModelStack, allowedIPs: [String], answer: String, moved: String,
    ) async throws -> (adds: Int, deletes: Int) {
        var profile = stack.host.profile
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        profile.peers[0].allowedIPs = try allowedIPs.map(IPAddressRange.init)
        profile.protection.ipv6Policy = allowedIPs.contains("0.0.0.0/0") ? .blockOutside : .allowOutside
        _ = try await stack.host.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        await stack.host.ports.setAnswers([answer])
        let generation = try await stack.start()
        let before = stack.model.requests.count
        await stack.host.ports.setAnswers([moved])
        try await stack.controller.refreshEndpoints(generation: generation)
        let sent = stack.model.requests.dropFirst(before)
        return (
            sent.filter { $0.type == RouteOperation.add.rawValue }.count,
            sent.filter { $0.type == RouteOperation.delete.rawValue }.count,
        )
    }

    private static func scoped(_ stack: ModelStack) -> Set<String> {
        Set(stack.model.owned.filter { $0.scope == 4 }.map(key))
    }

    @Test
    func `a split tunnel whose re-resolved endpoint moves under its allowed IPs gains the scoped halves`() async throws {
        let stack = try await ModelStack()
        let sent = try await Self.refreshed(
            stack, allowedIPs: ["10.77.0.0/24", "203.0.113.0/24"], answer: "198.51.100.7", moved: "203.0.113.9",
        )
        #expect(Self.scoped(stack) == ["192.0.2.1/host@4", "0.0.0.0/1@4", "128.0.0.0/1@4"])
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.portRoutes == true)
        // Install before remove: the canary stays in place and only the two halves are added.
        #expect(sent.adds == 2 && sent.deletes == 0)
        #expect(try stack.model.boundSend(to: "203.0.113.9", interfaceIndex: 4) == 0)
        try await stack.controller.stop(profileID: stack.host.profile.id, connectionUID: ControllerHarness.uid)
        #expect(stack.model.owned.isEmpty)
        await stack.controller.cancelBackgroundWork()
    }

    @Test
    func `a split tunnel whose re-resolved endpoint moves out of its allowed IPs loses the scoped halves`() async throws {
        let stack = try await ModelStack()
        _ = try await Self.refreshed(
            stack, allowedIPs: ["10.77.0.0/24", "203.0.113.0/24"], answer: "203.0.113.9", moved: "198.51.100.7",
        )
        #expect(Self.scoped(stack) == ["192.0.2.1/host@4"])
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.portRoutes == false)
        #expect(try stack.model.boundSend(to: "198.51.100.7", interfaceIndex: 4) == 0)
        try await stack.controller.stop(profileID: stack.host.profile.id, connectionUID: ControllerHarness.uid)
        #expect(stack.model.owned.isEmpty)
        await stack.controller.cancelBackgroundWork()
    }
}

private extension PortExclusionRouteTests {
    @Test
    func `a full tunnel keeps the scoped halves when its endpoint is re-resolved`() async throws {
        let stack = try await ModelStack()
        let sent = try await Self.refreshed(stack, allowedIPs: ["0.0.0.0/0"], answer: "198.51.100.7", moved: "203.0.113.9")
        #expect(Self.scoped(stack) == ["192.0.2.1/host@4", "0.0.0.0/1@4", "128.0.0.0/1@4"])
        #expect(sent.adds == 0 && sent.deletes == 0)
        #expect(try stack.model.boundSend(to: "203.0.113.9", interfaceIndex: 4) == 0)
        await stack.controller.cancelBackgroundWork()
    }

    @Test
    func `an endpoint refresh with unchanged candidates touches no route`() async throws {
        for allowedIPs in [["0.0.0.0/0"], ["10.77.0.0/24"]] {
            let stack = try await ModelStack()
            let owned = { Set(stack.model.owned.map(Self.key)) }
            let sent = try await Self.refreshed(stack, allowedIPs: allowedIPs, answer: "198.51.100.7", moved: "198.51.100.7")
            #expect(sent.adds == 0 && sent.deletes == 0)
            #expect(owned().contains("0.0.0.0/1@4") == (allowedIPs == ["0.0.0.0/0"]))
            await stack.controller.cancelBackgroundWork()
        }
    }

    /// The underlay of `ModelStack` with IPv6 on the same interface, or with another local network.
    private static func moved(_ stack: ModelStack, ipv6Router: String? = nil, lan: [String] = []) async throws {
        try await stack.controller.pathChanged(UnderlaySnapshot(
            v4: 4, v6: ipv6Router == nil ? nil : 4, resolvers: ["192.0.2.53"], interfaceNames: ["en0"], interfaceV4Name: "en0",
            interfaceV6Name: ipv6Router == nil ? nil : "en0", lanSubnets: lan.map(IPAddressRange.init), ipv4Router: "192.0.2.254",
            ipv6Router: ipv6Router,
        ), satisfied: true)
    }

    /// The engine's IPv6 socket is bound to en0 as the IPv4 one is; under ::/1 and 8000::/1 it needs a scoped route too.
    /// `refused`: a system that does not take those routes leaves the tunnel as it was without them.
    @Test(arguments: [false, true])
    func `a full tunnel to an IPv6 endpoint owns scoped IPv6 halves through the IPv6 router`(refused: Bool) async throws {
        let stack = try await ModelStack()
        try stack.model.assign([IPAddressRange("2001:db8:2::10/64")], to: "en0")
        if refused {
            try stack.model.failAdds(of: "::", error: ENETUNREACH, scoped: true)
        }
        try await Self.moved(stack, ipv6Router: "fe80::1")
        await stack.host.ports.setAnswers(["2001:db8:1::7"])
        var profile = stack.host.profile
        profile.interface.addresses = try ["10.77.0.2/24", "fd77::2/64"].map(IPAddressRange.init)
        profile.peers[0].allowedIPs = try ["0.0.0.0/0", "::/0"].map(IPAddressRange.init)
        profile.protection.ipv6Policy = .tunnel
        _ = try await stack.host.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        let generation = try await stack.start()
        #expect(await stack.controller.status.phase == .active(generation))
        let resources = try #require(stack.journal.snapshot().resources.first)
        #expect(resources.canaryRoute?.ipv6Router == (refused ? nil : "fe80::1"))
        let expected: Set<String> = refused ? ["192.0.2.1/host@4"] : ["192.0.2.1/host@4", "::/1@4", "8000::/1@4"]
        #expect(Self.scoped(stack) == expected)
        #expect(try stack.model.boundSend(to: "2001:db8:1::7", interfaceIndex: 4) == (refused ? ENETUNREACH : 0))
        let underlayRoutes = try #require(resources.canaryRoute?.routes)
        #expect(Array(resources.routes.prefix(underlayRoutes.count)) == underlayRoutes)
        try await stack.controller.stop(profileID: stack.host.profile.id, connectionUID: ControllerHarness.uid)
        #expect(stack.model.owned.isEmpty)
        await stack.controller.cancelBackgroundWork()
    }

    #if WGEX_LAB_BUILD
        @Test(arguments: ["::", "8000::"])
        func `a refused scoped IPv6 half is named as IPv6`(_ half: String) async throws {
            let stack = try await ModelStack()
            try stack.model.assign([IPAddressRange("2001:db8:2::10/64")], to: "en0")
            try stack.model.failAdds(of: half, error: ENETUNREACH, scoped: true)
            try await Self.moved(stack, ipv6Router: "fe80::1")
            await stack.host.ports.setAnswers(["2001:db8:1::7"])
            var profile = stack.host.profile
            profile.interface.addresses = try ["10.77.0.2/24", "fd77::2/64"].map(IPAddressRange.init)
            profile.peers[0].allowedIPs = try ["0.0.0.0/0", "::/0"].map(IPAddressRange.init)
            profile.protection.ipv6Policy = .tunnel
            _ = try await stack.host.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
            let lines = Mutex<[String]>([])
            try await DaemonDiagnostics.$publicLineObserver.withValue({ line in lines.withLock { $0.append(line) } }) {
                _ = try await stack.start()
            }
            let refusals = lines.withLock { $0.filter { $0.hasPrefix("route install failed") } }
            #expect(refusals.contains("route install failed, route: underlay ipv6 code: 51"))
            #expect(!refusals.contains { $0.contains("underlay ipv4") })
            try await stack.controller.stop(profileID: stack.host.profile.id, connectionUID: ControllerHarness.uid)
            await stack.controller.cancelBackgroundWork()
        }
    #endif

    /// The Mac's own on-link route for a local network with one of the tunnel's ranges is no other VPN: the tunnel comes up
    /// without that route, says so, and takes the route back on the next network.
    @Test
    func `a local network with one of the tunnel's ranges leaves out that route alone, until the Mac moves on`() async throws {
        let stack = try await ModelStack()
        try stack.model.seed("192.168.1.0", prefix: 24, scope: 0, index: 4, flags: 0x101, gateway: "192.168.1.10")
        try await Self.moved(stack, lan: ["192.168.1.0/24"])
        try await Self.split(stack)
        let generation = try await stack.start()
        #expect(await stack.controller.status.phase == .active(generation))
        #expect(await stack.controller.status.localNetworkOverlaps == ["192.168.1.0/24"])
        #expect(Set(stack.model.owned.map(Self.key)) == ["192.0.2.1/host@4", "10.77.0.0/24@0"])
        #expect(stack.model.entries.contains { Self.key($0) == "192.168.1.0/24@0" })
        try stack.model.drop("192.168.1.0")
        try await Self.moved(stack, lan: ["198.51.100.0/24"])
        #expect(await stack.controller.status.localNetworkOverlaps.isEmpty)
        #expect(Set(stack.model.owned.map(Self.key)) == ["192.0.2.1/host@4", "10.77.0.0/24@0", "192.168.1.0/24@0"])
        await stack.controller.cancelBackgroundWork()
    }

    /// Wi-Fi with one of the tunnel's ranges stays connected while Ethernet is the primary interface: its own route is no other
    /// VPN there either. When Wi-Fi goes, only the route table changes, and the tunnel takes its route back.
    @Test(arguments: [false, true])
    func `a second network with one of the tunnel's ranges leaves out that route too`(pluggedInLater: Bool) async throws {
        let stack = try await ModelStack()
        stack.model.attach("en5", index: 5)
        try stack.model.assign([IPAddressRange("203.0.113.10/24")], to: "en5")
        try stack.model.seed("192.168.1.0", prefix: 24, scope: 0, index: 4, flags: 0x101, gateway: "192.168.1.10")
        try await Self.split(stack)
        let ethernet = try UnderlaySnapshot(
            v4: 5, v6: nil, resolvers: ["203.0.113.53"], interfaceNames: ["en5"], interfaceV4Name: "en5",
            lanSubnets: [IPAddressRange("203.0.113.0/24")], ipv4Router: "203.0.113.1",
        )
        if pluggedInLater {
            try await Self.moved(stack, lan: ["192.168.1.0/24"])
        } else {
            try await stack.controller.pathChanged(ethernet, satisfied: true)
        }
        let generation = try await stack.start()
        await stack.host.handshake(generation, on: stack.controller)
        if pluggedInLater {
            try await stack.controller.pathChanged(ethernet, satisfied: true)
        }
        #expect(await stack.controller.status.phase == .active(generation))
        #expect(await stack.controller.status.localNetworkOverlaps == ["192.168.1.0/24"])
        #expect(await stack.controller.policyUnroutedRanges.map(\.stringRepresentation) == ["192.168.1.0/24"])
        #expect(Set(stack.model.owned.map(Self.key)) == ["192.0.2.1/host@5", "10.77.0.0/24@0"])

        try stack.model.drop("192.168.1.0")
        try await stack.controller.networkChanged(trigger: .route)
        #expect(await stack.controller.status.localNetworkOverlaps.isEmpty)
        #expect(Set(stack.model.owned.map(Self.key)) == ["192.0.2.1/host@5", "10.77.0.0/24@0", "192.168.1.0/24@0"])
        #expect(await stack.controller.status.phase == .active(generation))
        await stack.controller.cancelBackgroundWork()
    }

    @Test
    func `another VPN's route for a range the local network also uses is still refused`() async throws {
        let stack = try await ModelStack()
        try stack.model.seed("192.168.1.0", prefix: 24, scope: 0, index: 9, flags: 0x801, gateway: "10.77.0.1")
        try await Self.moved(stack, lan: ["192.168.1.0/24"])
        try await Self.split(stack)
        await #expect(throws: DaemonFailure.foreignRoute) { try await stack.start() }
        #expect(await stack.controller.status.localNetworkOverlaps.isEmpty)
        await stack.controller.cancelBackgroundWork()
    }

    private static func split(_ stack: ModelStack) async throws {
        var profile = stack.host.profile
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        profile.peers[0].allowedIPs = try ["10.77.0.0/24", "192.168.1.0/24"].map(IPAddressRange.init)
        profile.protection.ipv6Policy = .allowOutside
        _ = try await stack.host.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
    }

    @Test
    func `only the canary host and the halves of each family may carry a scoped router gateway`() throws {
        func build(_ destination: String, _ prefix: UInt8, _ gateway: String = "192.0.2.254") throws -> Data {
            try RouteMessageCodec.build(
                .add, route: RouteSpec(destination: destination, prefixLength: prefix, interfaceName: "en0"),
                index: 4, sequence: 1, pid: 1, gateway: gateway,
            )
        }
        for destination in ["::", "8000::"] {
            let message = try RouteMessageCodec.parse(build(destination, 1, "fe80::1"))
            #expect(message.flags & 0x1000002 == 0x1000002)
            // A link-local router travels with its interface and is compared without it.
            #expect(try RouteMessageCodec.address(#require(message.addresses[1]))?.address == "fe80:4::1")
            #expect(RouteMessageCodec.router(message)?.address == "fe80::1")
        }
        #expect(throws: DaemonFailure.routeInvalidRoute) { try build("2001:db8::", 32, "fe80::1") }
        #expect(throws: DaemonFailure.routeInvalidRoute) { try build("0.0.0.0", 1, "fe80::1") }
        for (destination, prefix) in [("192.0.2.1", UInt8(32)), ("0.0.0.0", 1), ("128.0.0.0", 1)] {
            let message = try RouteMessageCodec.parse(build(destination, prefix))
            #expect(message.flags & 0x1000002 == 0x1000002)
        }
        for (destination, prefix) in [("0.0.0.0", UInt8(0)), ("10.0.0.0", 8), ("128.0.0.0", 2), ("::", 1)] {
            #expect(throws: DaemonFailure.routeInvalidRoute) { try build(destination, prefix) }
        }
    }

    @Test
    func `a canary journalled before the halves decodes without them`() throws {
        let identity = TunnelIdentity(name: "en0", interfaceIndex: 4)
        let canary = try OwnedCanaryRoute(identity: identity, router: "192.0.2.254")
        var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(canary.withPortRoutes(true))) as? [String: Any])
        object["portRoutes"] = nil
        let decoded = try JSONDecoder().decode(OwnedCanaryRoute.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(decoded == canary && decoded.routes == [canary.route])
        let withHalves = canary.withPortRoutes(true)
        #expect(withHalves != canary && withHalves.routes.count == 3 && withHalves.routes.first == canary.route)
        #expect(try JSONDecoder().decode(OwnedCanaryRoute.self, from: JSONEncoder().encode(withHalves)) == withHalves)
        // The IPv6 router is absent from an older record and from one without IPv6 halves.
        #expect(object["ipv6Router"] == nil && canary.ipv6Router == nil)
        let both = withHalves.withIPv6Router("fe80::1")
        #expect(both.routes.count == 5 && both.withPortRoutes(false).routes.count == 3 && both.withIPv6Router(nil) == withHalves)
        #expect(try JSONDecoder().decode(OwnedCanaryRoute.self, from: JSONEncoder().encode(both)) == both)
    }
}
