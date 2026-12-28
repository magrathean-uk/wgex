// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXEngineInterface

/// A hostile local network must not choose what leaves the tunnel: a tunnel that sets DNS servers resolves its excluded
/// names through them, once it is up, and never on the physical network. The fake network resolver lies throughout.
@Suite(.timeLimit(.minutes(1)))
private struct ExclusionTunnelDNSTests {
    private static let name = "excluded.example.test"
    private static let lie = "203.0.113.10"

    private static func harness(dns: Bool = true) async throws -> (ControllerHarness, Generation) {
        let harness = try ControllerHarness()
        await harness.ports.setAnswers([lie])
        harness.ports.dns.setNetworkAnswers(["203.0.113.77"], for: "peer.example.test")
        var profile = try ControllerHarness.makeProfile()
        profile.exclusions = try TunnelExclusions(entries: [name])
        if !dns {
            profile.interface.dns = []
        }
        try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        let epoch = try await harness.controller.start(
            profileID: profile.id, connectionUID: ControllerHarness.uid, secrets: ControllerHarness.bundle(),
        )
        return (harness, epoch)
    }

    private static func routed(_ harness: ControllerHarness, _ epoch: Generation) async throws -> [IPAddressRange] {
        try await #require(harness.ports.routeItems[epoch]).map { try IPAddressRange("\($0.destination)/\($0.prefixLength)") }
    }

    @Test
    func `nothing is excluded until the tunnel's DNS has answered, and the local network is never asked`() async throws {
        let (harness, epoch) = try await Self.harness()
        let status = await harness.controller.status
        #expect(status.unresolvedExclusions == [Self.name])
        #expect(status.resolvedExclusions == nil)
        #expect(await harness.ports.modifiers.allSatisfy(\.exclusions.isEmpty))
        let routes = try await Self.routed(harness, epoch)
        #expect(routes.allSatisfy { $0.networkPrefixLength > 0 } && routes.count == 4)

        harness.clock.advance(.seconds(1)); try await harness.controller.tick()
        let applied = try IPAddressRange("198.51.100.7")
        #expect(await harness.ports.modifiers.last?.exclusions == [applied])
        #expect(try await Self.routed(harness, epoch).allSatisfy { !$0.overlaps(applied) })
        let report = await harness.controller.status
        #expect(report.unresolvedExclusions.isEmpty)
        #expect(report.resolvedExclusions == [ExclusionResolution(name: Self.name, addresses: ["198.51.100.7"], source: .tunnel)])
        // The query left on the tunnel's interface towards the tunnel's own DNS server; the name never went to the network.
        let query = try #require(harness.ports.dns.tunnelQueries.first)
        #expect(query.host == Self.name && query.servers == ["10.77.0.1"] && query.interfaceIndex > 0)
        #expect(!harness.ports.dns.physicalLookups.contains(Self.name))
        // The pass rule follows the status in the packet filter's journal, and the journalled routes match what is installed.
        let journalled = harness.journal.snapshot().resources.first { $0.generation == epoch }?.routes ?? []
        #expect(try await Set(journalled) == Set(#require(harness.ports.routeItems[epoch])))
    }

    @Test
    func `roaming onto a network that lies changes nothing, and a silent tunnel DNS leaves the name in the tunnel`() async throws {
        let (harness, epoch) = try await Self.harness()
        harness.ports.dns.setTunnelAnswers(nil)
        harness.clock.advance(.seconds(1)); try await harness.controller.tick()
        #expect(await harness.controller.status.unresolvedExclusions == [Self.name])
        #expect(await harness.ports.modifiers.allSatisfy(\.exclusions.isEmpty))

        // A reconnect on a network that now answers with another service's address: still nothing is excluded.
        await harness.ports.setAnswers(["192.0.2.99"])
        try await harness.controller.refreshEndpoints(generation: epoch)
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        harness.clock.advance(.seconds(12)); try await harness.controller.tick()
        #expect(await harness.ports.modifiers.allSatisfy(\.exclusions.isEmpty))
        #expect(!harness.ports.dns.physicalLookups.contains(Self.name))

        // The tunnel's DNS comes back: the retry (never sooner than the retry wait) applies its answer, not the network's.
        harness.ports.dns.setTunnelAnswers(["198.51.100.7"])
        harness.clock.advance(.seconds(TunnelController.exclusionRetrySeconds)); try await harness.controller.tick()
        #expect(try await harness.ports.modifiers.last?.exclusions == [IPAddressRange("198.51.100.7")])
        #expect(await harness.controller.status.unresolvedExclusions.isEmpty)
    }

    @Test
    func `the tunnel's answer is asked again on the refresh timer and a moved name re-carves routes and policy`() async throws {
        let (harness, epoch) = try await Self.harness()
        harness.clock.advance(.seconds(1)); try await harness.controller.tick()
        harness.ports.dns.setTunnelAnswers(["198.51.100.8"])
        harness.clock.advance(.seconds(TunnelController.exclusionRefreshSeconds - 10)); try await harness.controller.tick()
        #expect(harness.ports.dns.tunnelQueries.count == 1)
        harness.clock.advance(.seconds(10))
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        try await harness.controller.tick()
        let moved = try IPAddressRange("198.51.100.8"), old = try IPAddressRange("198.51.100.7")
        // The moved name's previous address stays excluded for one more refresh period, so a connection to it is not cut.
        #expect(await harness.ports.modifiers.last?.exclusions == [old, moved])
        var routes = try await Self.routed(harness, epoch)
        #expect(!routes.contains { $0.overlaps(old) } && !routes.contains { $0.overlaps(moved) })
        #expect(await harness.controller.status.resolvedExclusions?.first?.addresses == ["198.51.100.8", "198.51.100.7"], "newest first")
        // The next refresh brings the same answer: the old address goes back to the tunnel.
        harness.clock.advance(.seconds(TunnelController.exclusionRefreshSeconds)); try await harness.controller.tick()
        #expect(await harness.ports.modifiers.last?.exclusions == [moved])
        routes = try await Self.routed(harness, epoch)
        #expect(routes.contains { $0.contains(old) } && !routes.contains { $0.overlaps(moved) })
    }

    @Test
    func `a tunnel without DNS servers resolves on the local network and the status says so`() async throws {
        let (harness, _) = try await Self.harness(dns: false)
        let address = try IPAddressRange(Self.lie)
        #expect(await harness.ports.modifiers.last?.exclusions == [address])
        let report = await harness.controller.status
        #expect(report.resolvedExclusions == [ExclusionResolution(name: Self.name, addresses: [Self.lie], source: .network)])
        harness.clock.advance(.seconds(400)); try await harness.controller.tick()
        #expect(harness.ports.dns.tunnelQueries.isEmpty)
    }
}
