// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXEngineInterface

/// Routes that an exclusion change could not replace are still owed, although the change itself is already recorded.
@Suite(.timeLimit(.minutes(1)))
private struct ExclusionOwedRoutesTests {
    private static func harness() async throws -> (ControllerHarness, Generation) {
        let harness = try ControllerHarness()
        harness.ports.dns.setNetworkAnswers(["203.0.113.77"], for: "peer.example.test")
        var profile = try ControllerHarness.makeProfile()
        profile.exclusions = try TunnelExclusions(entries: ["excluded.example.test"])
        try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        let epoch = try await harness.controller.start(
            profileID: profile.id, connectionUID: ControllerHarness.uid, secrets: ControllerHarness.bundle(),
        )
        return (harness, epoch)
    }

    private static func excludes(_ harness: ControllerHarness, _ epoch: Generation, _ address: String) async throws -> Bool {
        let range = try IPAddressRange(address)
        let routes = try await #require(harness.ports.routeItems[epoch])
        return try !routes.contains { try IPAddressRange("\($0.destination)/\($0.prefixLength)").overlaps(range) }
    }

    @Test
    func `a retry installs the routes of an exclusion released for a server address`() async throws {
        let (harness, epoch) = try await Self.harness()
        harness.clock.advance(.seconds(1)); try await harness.controller.tick()
        #expect(try await Self.excludes(harness, epoch, "198.51.100.7"))
        // The server now answers at the excluded address, and the routes that take it back into the tunnel are refused.
        harness.ports.dns.setNetworkAnswers(["198.51.100.7"], for: "peer.example.test")
        harness.trace.fail(at: "routes.refused")
        await #expect(throws: (any Error).self) { try await harness.controller.refreshEndpoints(generation: epoch) }
        #expect(try await Self.excludes(harness, epoch, "198.51.100.7"))
        try await harness.controller.refreshEndpoints(generation: epoch)
        #expect(try await !Self.excludes(harness, epoch, "198.51.100.7"))
    }

    @Test
    func `the next lookup installs the routes of an answer that failed to apply`() async throws {
        let (harness, epoch) = try await Self.harness()
        harness.trace.fail(at: "routes.refused")
        harness.clock.advance(.seconds(1))
        try? await harness.controller.tick()
        #expect(try await !Self.excludes(harness, epoch, "198.51.100.7"))
        // The same answer again, so the recorded ranges do not change. A maintenance retry may come first.
        let peer = try #require(harness.profile.peers.first?.publicKey)
        for _ in 0 ..< 3 {
            harness.clock.advance(.seconds(TunnelController.exclusionRefreshSeconds))
            await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
            try? await harness.controller.tick()
        }
        #expect(try await Self.excludes(harness, epoch, "198.51.100.7"))
    }
}
