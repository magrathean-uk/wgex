// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXEngineInterface

/// Excluded host names, as the independent review found them: a rotating answer is not cut at once, a tunnel whose DNS is on
/// the local network is resolved as one without DNS, and no resolver can make a special address or the tunnel's server an
/// exclusion.
@Suite(.timeLimit(.minutes(1)))
private struct ExclusionNameReviewTests {
    private static let name = "excluded.example.test"
    private static let first = "198.51.100.7"

    private static func lan() throws -> UnderlaySnapshot {
        try UnderlaySnapshot(
            v4: 4, v6: 6, resolvers: ["192.0.2.53"], interfaceNames: ["underlay-test"],
            lanSubnets: [IPAddressRange("192.168.1.0/24")], ipv4Router: "192.168.1.1",
        )
    }

    private static func harness(
        dns: [String] = ["10.77.0.1"], allowed: [String]? = nil, endpoint: String? = nil, answers: [String] = ["203.0.113.10"],
        server: String = "203.0.113.77", entries: [String] = [name], underlay: UnderlaySnapshot = ControllerHarness.underlay,
    ) async throws -> (ControllerHarness, Generation) {
        let harness = try ControllerHarness(underlay: underlay)
        await harness.ports.setAnswers(answers)
        harness.ports.dns.setNetworkAnswers([server], for: "peer.example.test")
        var profile = try ControllerHarness.makeProfile()
        profile.exclusions = try TunnelExclusions(entries: entries)
        profile.interface.dns = try dns.map { try DNSServer($0) }
        if let allowed {
            profile.peers[0].allowedIPs = try allowed.map { try IPAddressRange($0) }
        }
        if let endpoint {
            profile.peers[0].endpoint = try Endpoint(endpoint)
        }
        try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        let epoch = try await harness.controller.start(
            profileID: profile.id, connectionUID: ControllerHarness.uid, secrets: ControllerHarness.bundle(),
        )
        return (harness, epoch)
    }

    /// Lets time pass with a live peer (the tick's lookup runs only while the tunnel is active), then runs the tick.
    private static func pass(_ seconds: Int, _ harness: ControllerHarness, _ epoch: Generation) async throws {
        harness.clock.advance(.seconds(seconds))
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        try await harness.controller.tick()
    }

    private static func exclusions(_ harness: ControllerHarness) async -> [IPAddressRange]? {
        await harness.ports.modifiers.last?.exclusions
    }

    private static func ranges(_ texts: [String]) -> [IPAddressRange] {
        texts.compactMap { try? IPAddressRange($0) }.sorted()
    }

    // MARK: A changed answer is held for one more refresh period

    @Test
    func `a different answer keeps the previous addresses for one more period, newest first, at most eight`() async throws {
        let (harness, epoch) = try await Self.harness()
        let older = (1 ... 8).map { "198.51.100.\($0)" }, newer = (21 ... 28).map { "198.51.100.\($0)" }
        harness.ports.dns.setTunnelAnswers(older)
        try await Self.pass(1, harness, epoch)
        #expect(await Self.exclusions(harness) == Self.ranges(older))
        harness.ports.dns.setTunnelAnswers(newer)
        try await Self.pass(TunnelController.exclusionRefreshSeconds, harness, epoch)
        #expect(await Self.exclusions(harness) == Self.ranges(newer), "the cap of eight per name keeps the newest answer")
        let addresses = await harness.controller.status.resolvedExclusions?.first?.addresses
        #expect(addresses == newer)
        // Held: a smaller new answer leaves room for the older addresses behind it, newest first.
        harness.ports.dns.setTunnelAnswers(["198.51.100.40"])
        try await Self.pass(TunnelController.exclusionRefreshSeconds, harness, epoch)
        let held = await harness.controller.status.resolvedExclusions?.first?.addresses
        #expect(held == ["198.51.100.40"] + newer.prefix(7))
        try await Self.pass(TunnelController.exclusionRefreshSeconds, harness, epoch)
        #expect(await Self.exclusions(harness) == Self.ranges(["198.51.100.40"]), "one period later they go")
    }

    @Test
    func `a failed lookup keeps the name excluded for the same period, then returns it to the tunnel`() async throws {
        let (harness, epoch) = try await Self.harness()
        try await Self.pass(1, harness, epoch)
        #expect(await Self.exclusions(harness) == Self.ranges([Self.first]))
        harness.ports.dns.setTunnelAnswers(nil)
        try await Self.pass(TunnelController.exclusionRefreshSeconds, harness, epoch)
        #expect(await Self.exclusions(harness) == Self.ranges([Self.first]), "held through the grace")
        try await Self.pass(TunnelController.exclusionRetrySeconds + 1, harness, epoch)
        #expect(await Self.exclusions(harness) == Self.ranges([Self.first]), "still held at the retry")
        try await Self.pass(TunnelController.exclusionRefreshSeconds, harness, epoch)
        #expect(await Self.exclusions(harness)?.isEmpty == true)
        #expect(await harness.controller.status.unresolvedExclusions == [Self.name])
    }

    @Test
    func `a network change gives the old answers no grace`() async throws {
        let (harness, epoch) = try await Self.harness()
        try await Self.pass(1, harness, epoch)
        harness.ports.dns.setTunnelAnswers(["198.51.100.8"])
        try await harness.controller.refreshEndpoints(generation: epoch)
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        try await Self.pass(TunnelController.exclusionMinimumGapSeconds + 2, harness, epoch)
        #expect(await Self.exclusions(harness) == Self.ranges(["198.51.100.8"]), "the old network's answer is not held")
    }

    // MARK: DNS on the local network

    @Test
    func `a tunnel whose DNS servers are all on the local network resolves names on the local network, labelled so`() async throws {
        let (harness, epoch) = try await Self.harness(dns: ["192.168.1.53"], allowed: ["10.77.0.0/24"], underlay: Self.lan())
        #expect(await Self.exclusions(harness) == Self.ranges(["203.0.113.10"]))
        let report = await harness.controller.status
        #expect(report.resolvedExclusions == [ExclusionResolution(name: Self.name, addresses: ["203.0.113.10"], source: .network)])
        try await Self.pass(400, harness, epoch)
        #expect(harness.ports.dns.tunnelQueries.isEmpty, "nothing is bound to the tunnel interface, where WireGuard would drop it")
    }

    @Test
    func `when some DNS servers are inside the tunnel only those are asked`() async throws {
        let (harness, epoch) = try await Self.harness(dns: ["192.168.1.53", "10.77.0.1"], allowed: ["10.77.0.0/24"], underlay: Self.lan())
        try await Self.pass(1, harness, epoch)
        #expect(harness.ports.dns.tunnelQueries.first?.servers == ["10.77.0.1"])
        #expect(await harness.controller.status.resolvedExclusions?.first?.source == .tunnel)
    }

    /// No AllowedIPs entry carries the server, so WireGuard would drop a lookup bound to the tunnel.
    @Test
    func `a tunnel whose DNS server is outside AllowedIPs resolves names on the network it is asked on`() async throws {
        let (harness, _) = try await Self.harness(dns: ["1.1.1.1"], allowed: ["10.0.0.0/8"])
        let status = await harness.controller.status
        #expect(status.unresolvedExclusions.isEmpty)
        #expect(status.resolvedExclusions?.map(\.source) == [.network])
        await harness.controller.cancelBackgroundWork()
    }

    /// The width floor narrows the passes that name a whole subnet, not the decision that a DNS server is on the local network.
    @Test
    func `a LAN DNS server on a network wider than sixteen bits is still passed as LAN DNS`() throws {
        var profile = try ControllerHarness.makeProfile()
        profile.interface.dns = try [DNSServer("10.1.2.3")]
        profile.peers[0].allowedIPs = try [IPAddressRange("192.168.5.0/24")]
        let underlay = try UnderlaySnapshot(
            v4: 4, v6: nil, resolvers: [], interfaceNames: ["en0"], lanSubnets: [IPAddressRange("10.0.0.0/8")], ipv4Router: "10.0.0.1",
        )
        let (context, _) = try PFPolicyModel.configuredProfile(
            profile, PolicyModifiers(allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: underlay),
            underlayName: "en0", consoleUID: 501, portNAT6: nil,
        )
        #expect(context.lanTunnelDNS.map(\.text) == ["10.1.2.3"])
        #expect(context.tunnelDNS.isEmpty)
        #expect(context.lanSubnets.map(\.description) == ["10.0.0.1/32"], "the passes stay narrowed to the gateway")
        let text = try PacketFilterRenderer.render(
            phase: .connected, modifiers: PFModifiers(), context: PFContext(
                underlay: PFInterface("en0"), tunnel: PFInterface("utun7"), lanTunnelDNS: context.lanTunnelDNS,
                lanSubnets: context.lanSubnets, tunnelRanges: context.tunnelRanges, consoleUID: 501, localSubnets: underlay.localSubnets,
            ),
        )
        #expect(text.contains("10.1.2.3"), "the DNS server is passed on the physical interface")
    }

    // MARK: Answers that are never an exclusion

    @Test(arguments: [ExclusionResolution.Source.network, .tunnel])
    func `an answer that is a server address of the tunnel or a special address is dropped, whoever gave it`(
        source: ExclusionResolution.Source,
    ) throws {
        var profile = try ControllerHarness.makeProfile()
        profile.exclusions = try TunnelExclusions(entries: [Self.name])
        let bad = [
            "198.51.100.9", "0.0.0.5", "127.0.0.1", "169.254.1.1", "224.0.0.251", "239.1.1.1", "255.255.255.255", "::", "::1",
            "fe80::1", "ff02::fb",
        ]
        let good = ["203.0.113.5", "2001:db8::5"]
        let state = try TunnelController.exclusionState(
            profile, found: [Self.name: (bad + good).map { try IPAddressRange($0) }], source: source,
            endpoints: [IPAddressRange("198.51.100.9")],
        )
        #expect(state.resolved.sorted() == Self.ranges(good))
        #expect(state.unresolved.isEmpty)
    }

    @Test
    func `a local network that answers with the tunnel's endpoint address excludes nothing`() async throws {
        let (harness, _) = try await Self.harness(
            dns: [], endpoint: "198.51.100.9:51820", answers: ["198.51.100.9", "127.0.0.1", "203.0.113.5"],
        )
        #expect(await Self.exclusions(harness) == Self.ranges(["203.0.113.5"]))
    }

    // MARK: A server given by name (#238)

    private static func expectOnly(
        _ address: String, excludedIn harness: ControllerHarness, _ epoch: Generation, not server: String,
    ) async throws {
        #expect(await exclusions(harness) == ranges([address]))
        #expect(await harness.controller.status.resolvedExclusions?.map(\.addresses) == [[address]])
        let routes = try await #require(harness.ports.routeItems[epoch])
            .map { try IPAddressRange("\($0.destination)/\($0.prefixLength)") }
        let excluded = try IPAddressRange(address), kept = try IPAddressRange(server)
        #expect(!routes.contains { $0.overlaps(excluded) })
        #expect(routes.contains { $0.contains(kept) })
    }

    @Test(arguments: [("198.51.100.9", "203.0.113.5"), ("2001:db8::9", "2001:db8::5")], [ExclusionResolution.Source.network, .tunnel])
    func `an address of the tunnel's named server is never an exclusion, whoever answered it`(
        addresses: (server: String, other: String), source: ExclusionResolution.Source,
    ) async throws {
        let answers = [addresses.server, addresses.other]
        let (harness, epoch) = try await Self.harness(
            dns: source == .tunnel ? ["10.77.0.1"] : [], answers: answers, server: addresses.server,
        )
        harness.ports.dns.setTunnelAnswers(answers)
        try await Self.pass(1, harness, epoch)
        #expect(await harness.controller.selectedEndpoints.values.map(\.host) == [addresses.server])
        try await Self.expectOnly(addresses.other, excludedIn: harness, epoch, not: addresses.server)
    }

    @Test(arguments: [ExclusionResolution.Source.network, .tunnel])
    func `a server that moves to an excluded address takes it out of the exclusions before it is used`(
        source: ExclusionResolution.Source,
    ) async throws {
        let answers = ["198.51.100.9", "203.0.113.5"]
        let (harness, epoch) = try await Self.harness(dns: source == .tunnel ? ["10.77.0.1"] : [], answers: answers)
        harness.ports.dns.setTunnelAnswers(answers)
        try await Self.pass(1, harness, epoch)
        #expect(await Self.exclusions(harness) == Self.ranges(answers))
        harness.ports.dns.setNetworkAnswers(["198.51.100.9"], for: "peer.example.test")
        // No lookup of the excluded name follows here: with the tunnel's DNS the answer kept from before is what is checked.
        harness.ports.dns.setTunnelAnswers(nil)
        let queries = harness.ports.dns.tunnelQueries.count
        try await harness.controller.refreshEndpoints(generation: epoch)
        #expect(harness.ports.dns.tunnelQueries.count == queries)
        #expect(await harness.controller.selectedEndpoints.values.map(\.host) == ["198.51.100.9"])
        try await Self.expectOnly("203.0.113.5", excludedIn: harness, epoch, not: "198.51.100.9")
    }

    @Test
    func `a name whose every kept address became the server's is reported unresolved`() async throws {
        let (harness, epoch) = try await Self.harness()
        try await Self.pass(1, harness, epoch)
        #expect(await Self.exclusions(harness) == Self.ranges([Self.first]))
        harness.ports.dns.setNetworkAnswers([Self.first], for: "peer.example.test")
        try await harness.controller.refreshEndpoints(generation: epoch)
        #expect(await Self.exclusions(harness)?.isEmpty == true)
        #expect(await harness.controller.status.unresolvedExclusions == [Self.name])
        #expect(await harness.controller.status.resolvedExclusions == nil)
    }

    @Test
    func `an address excluded as a number too leaves the name's report but stays excluded`() async throws {
        let (harness, epoch) = try await Self.harness(entries: [Self.name, Self.first])
        try await Self.pass(1, harness, epoch)
        #expect(await harness.controller.status.resolvedExclusions?.map(\.addresses) == [[Self.first]])
        harness.ports.dns.setNetworkAnswers([Self.first], for: "peer.example.test")
        try await harness.controller.refreshEndpoints(generation: epoch)
        #expect(await Self.exclusions(harness) == Self.ranges([Self.first]))
        #expect(await harness.controller.status.resolvedExclusions == nil)
        #expect(await harness.controller.status.unresolvedExclusions == [Self.name])
    }

    @Test
    func `released addresses are neither held nor in the way of the next answer`() throws {
        var profile = try ControllerHarness.makeProfile()
        profile.exclusions = try TunnelExclusions(entries: [Self.name])
        let server = try IPAddressRange("198.51.100.9"), other = try IPAddressRange("203.0.113.5")
        var state = TunnelController.exclusionState(profile, found: [Self.name: [server, other]], source: .tunnel)
        state.held = [
            Self.name: HeldExclusionAnswer(addresses: [server], until: .seconds(9)),
            "second.example.test": HeldExclusionAnswer(addresses: [server, other], until: .seconds(9)),
        ]
        let released = state.release([server]), again = state.release([server])
        #expect(released && !again)
        #expect(state.held.mapValues(\.addresses) == ["second.example.test": [other]])
        #expect(state.fresh == [Self.name: [other]] && state.resolved == [other] && state.unresolved.isEmpty)
    }
}

private extension ExclusionNameReviewTests {
    /// The lookups fail from the refresh on, then answer something else before or near the end of the grace.
    @Test(arguments: [1, 8])
    func `an address held over a failed lookup leaves on time after a retry succeeds`(failures: Int) async throws {
        let (harness, epoch) = try await Self.harness()
        try await Self.pass(1, harness, epoch)
        harness.ports.dns.setTunnelAnswers(nil)
        try await Self.pass(TunnelController.exclusionRefreshSeconds, harness, epoch)
        for _ in 1 ..< failures {
            try await Self.pass(TunnelController.exclusionRetrySeconds, harness, epoch)
        }
        harness.ports.dns.setTunnelAnswers(["198.51.100.8"])
        try await Self.pass(TunnelController.exclusionRetrySeconds, harness, epoch)
        #expect(await Self.exclusions(harness) == Self.ranges([Self.first, "198.51.100.8"]))
        let elapsed = failures * TunnelController.exclusionRetrySeconds
        try await Self.pass(TunnelController.exclusionRefreshSeconds - elapsed, harness, epoch)
        #expect(await Self.exclusions(harness) == Self.ranges(["198.51.100.8"]))
    }
}
