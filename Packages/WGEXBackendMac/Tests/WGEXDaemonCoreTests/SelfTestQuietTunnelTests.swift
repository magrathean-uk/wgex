// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// Tunnels the self-test must judge by what they are: a quiet one that sends nothing by itself, and a full one routed in parts.
@Suite(.timeLimit(.minutes(1)))
private struct SelfTestQuietTunnelTests {
    private static let handshake = Date(timeIntervalSince1970: 1_700_000_000)

    @Test
    func `a quiet split tunnel handshakes on the test's own datagram and passes`() async throws {
        let probes = FakeSelfTestProbes()
        // As the engine: no handshake until something is sent, then the peer's keepalive answers each datagram.
        let tunnel = FakeSelfTestTunnel { _ in
            let sent = probes.calls.datagrams.count
            return SelfTestSample(lastHandshake: sent == 0 ? nil : Self.handshake, rxBytes: sent == 0 ? 0 : 92 + UInt64(sent) * 32)
        }
        let plan = try SelfTestPlan(interfaceIndex: 9, dnsServer: nil, routes: [IPAddressRange("192.168.1.0/24")])
        let clock = HostClock()
        let runner = SelfTestRunner(plan: plan, tunnel: tunnel, probes: probes, clock: clock)
        let result = await driveSelfTestClock(clock) { await runner.run() }
        #expect(result.passed && result.handshake == .passed && result.fallback == .passed)
        #expect(result.elapsedSeconds == 10)
        #expect(probes.calls.datagrams.map(\.address) == ["192.168.1.1", "192.168.1.1"])
    }

    @Test
    func `a quiet IPv6-only tunnel handshakes on a datagram into its own range`() async throws {
        let probes = FakeSelfTestProbes()
        let tunnel = FakeSelfTestTunnel { _ in
            let sent = probes.calls.datagrams.count
            return SelfTestSample(lastHandshake: sent == 0 ? nil : Self.handshake, rxBytes: sent == 0 ? 0 : 92 + UInt64(sent) * 32)
        }
        var plan = try SelfTestPlan(interfaceIndex: 9, dnsServer: nil, routes: [IPAddressRange("2001:db8:1::/64")])
        plan.ownAddresses = try [IPAddressRange("2001:db8:1::1/128")]
        let clock = HostClock()
        let runner = SelfTestRunner(plan: plan, tunnel: tunnel, probes: probes, clock: clock)
        let result = await driveSelfTestClock(clock) { await runner.run() }
        #expect(result.passed && result.handshake == .passed && result.fallback == .passed)
        #expect(probes.calls.datagrams.map(\.address) == ["2001:db8:1::2", "2001:db8:1::2"])
    }

    @Test
    func `a tunnel that routes all IPv4 as two halves must pass the HEAD like any full tunnel`() async throws {
        let probes = FakeSelfTestProbes()
        let harness = try ControllerHarness(selfTestProbes: probes)
        var profile = harness.profile
        profile.peers[0].allowedIPs = try [IPAddressRange("0.0.0.0/1"), IPAddressRange("128.0.0.0/1")]
        profile.protection.dnsPolicy = .systemDefault
        try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        let generation = try await harness.controller.startCutover(
            profileID: profile.id, connectionUID: ControllerHarness.uid, confirmWithin: 600, secrets: ControllerHarness.bundle(),
        )
        let trial = try #require(harness.journal.snapshot().cutover?.id)
        let peer = try PeerStatistics(
            publicKey: ControllerHarness.publicKey(keyFile: "client2.key"), endpoint: nil,
            lastHandshake: Self.handshake, rxBytes: 1000, txBytes: 10, persistentKeepalive: nil,
        )
        await harness.ports.engine?.setPeers([peer])
        await harness.ports.setAnswers(["17.253.144.77"])
        let result = try await harness.controller.runSelfTest(
            connectionUID: ControllerHarness.uid, deadlineSeconds: 10, onlyTrial: trial, expectedGeneration: generation,
        )
        #expect(result.passed && result.traffic == .passed)
        #expect(probes.calls.heads.map(\.address) == ["17.253.144.77"])
        await harness.controller.cancelBackgroundWork()
    }
}
