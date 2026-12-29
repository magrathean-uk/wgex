// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// The self-test's step logic, against fake probes and a manual clock (docs/design/migration.md section 4.2).
@Suite(.timeLimit(.minutes(1)))
private struct SelfTestRunnerTests {
    private static let handshake = Date(timeIntervalSince1970: 1_700_000_000)
    private static let seen = SelfTestSample(lastHandshake: handshake, rxBytes: 1000)

    /// The default routes are the two halves a full tunnel installs.
    private func plan(dns: String? = "10.77.0.1", routes: [String] = ["0.0.0.0/1", "128.0.0.0/1"]) throws -> SelfTestPlan {
        try SelfTestPlan(interfaceIndex: 9, dnsServer: dns, routes: routes.map { try IPAddressRange($0) })
    }

    private func run(
        _ plan: SelfTestPlan, tunnel: FakeSelfTestTunnel, probes: FakeSelfTestProbes, clock: HostClock = HostClock(),
        advancing: Set<Duration> = [.seconds(5)],
    ) async -> SelfTestResult {
        let runner = SelfTestRunner(plan: plan, tunnel: tunnel, probes: probes, clock: clock)
        return await driveSelfTestClock(clock, advancing: advancing) { await runner.run() }
    }

    @Test
    func `a full tunnel passes on handshake, DNS and the HTTPS HEAD, in that order`() async throws {
        let probes = FakeSelfTestProbes()
        let result = try await run(plan(), tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: probes)
        #expect(result.passed)
        #expect(result == SelfTestResult(
            handshake: .passed, dns: .passed, traffic: .passed, fallback: .notApplicable(.notNeeded), elapsedSeconds: 0,
        ))
        let calls = probes.calls
        #expect(calls.resolves.map(\.server) == ["10.77.0.1"] && calls.resolves.map(\.host) == ["captive.apple.com"])
        #expect(calls.heads.map(\.address) == ["17.253.144.10"] && calls.heads.map(\.host) == ["captive.apple.com"])
        #expect(calls.resolves.allSatisfy { $0.index == 9 } && calls.heads.allSatisfy { $0.index == 9 })
        #expect(calls.connects.isEmpty)
    }

    @Test
    func `a profile without DNS skips the DNS step and the HEAD and rests on received-bytes growth`() async throws {
        let probes = FakeSelfTestProbes()
        let tunnel = FakeSelfTestTunnel { read in SelfTestSample(lastHandshake: Self.handshake, rxBytes: read == 0 ? 1000 : 1400) }
        let result = try await run(plan(dns: nil), tunnel: tunnel, probes: probes)
        #expect(result.dns == .notApplicable(.noDNS))
        #expect(result.traffic == .notApplicable(.noDNS))
        #expect(result.passed && result.fallback == .passed)
        let calls = probes.calls
        #expect(calls.resolves.isEmpty && calls.heads.isEmpty && calls.connects.isEmpty)
        // The idle tunnel gets one datagram so the peer's passive keepalive arrives (weak evidence), inside the routes.
        #expect(calls.datagrams.map(\.address) == ["192.0.2.1"] && calls.datagrams.allSatisfy { $0.index == 9 })
    }

    @Test
    func `a handshake's own bytes are not traffic: no DNS, flat counters after the handshake fails`() async throws {
        var plan = try plan(dns: nil)
        plan.budget = .seconds(20)
        // The handshake response (92 bytes) is already in the counter when the handshake first shows.
        let tunnel = FakeSelfTestTunnel { read in
            read < 2 ? SelfTestSample(lastHandshake: nil, rxBytes: 0) : SelfTestSample(lastHandshake: Self.handshake, rxBytes: 92)
        }
        let result = await run(plan, tunnel: tunnel, probes: FakeSelfTestProbes())
        #expect(!result.passed && result.handshake == .passed && result.fallback == .failed(.noTraffic))
    }

    @Test
    func `the datagram goes to the first host of the first IPv4 route when TEST-NET is not routed, and to none without one`() throws {
        #expect(try plan(dns: nil, routes: ["10.0.0.0/8"]).datagramTarget == "10.0.0.1")
        #expect(try plan(dns: nil, routes: ["fd00::/8", "172.16.4.9/32"]).datagramTarget == "172.16.4.9")
        #expect(try plan(dns: nil, routes: ["fd00::/8"]).datagramTarget == "fd00::1")
        #expect(try plan(dns: nil, routes: ["::/1", "8000::/1"]).datagramTarget == "2001:db8::1")
        var own = try plan(dns: nil, routes: ["2001:db8:1::/64"])
        own.ownAddresses = try [IPAddressRange("2001:db8:1::1/64")]
        #expect(own.datagramTarget == "2001:db8:1::2")
        #expect(try plan(dns: nil, routes: ["ff00::/8", "fe80::/64"]).datagramTarget == nil)
        #expect(try plan(dns: nil, routes: []).datagramTarget == nil)
    }

    @Test
    func `without DNS and with flat received bytes the test fails at the budget`() async throws {
        var plan = try plan(dns: nil)
        plan.budget = .seconds(20)
        let result = await run(plan, tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: FakeSelfTestProbes())
        #expect(!result.passed)
        #expect(result.handshake == .passed && result.dns == .notApplicable(.noDNS) && result.fallback == .failed(.noTraffic))
        #expect(result.elapsedSeconds == 20)
    }

    @Test
    func `a split tunnel skips the HEAD, connects to the DNS server on port 53 and needs received bytes to grow`() async throws {
        let probes = FakeSelfTestProbes()
        // The tunnel carries 10.0.0.0/8 only; the resolved address is outside it.
        let tunnel = FakeSelfTestTunnel { read in SelfTestSample(lastHandshake: Self.handshake, rxBytes: read < 3 ? 1000 : 1500) }
        let result = try await run(plan(routes: ["10.0.0.0/8"]), tunnel: tunnel, probes: probes)
        #expect(result.passed)
        #expect(result.traffic == .notApplicable(.splitTunnel) && result.fallback == .passed)
        let calls = probes.calls
        #expect(calls.heads.isEmpty)
        // The first connect saw no growth (the counter was read before the probe's reply), so it was retried once.
        #expect(calls.connects.count == 2)
        #expect(calls.connects.allSatisfy { $0.address == "10.77.0.1" && $0.port == 53 && $0.index == 9 })
    }

    @Test
    func `a split tunnel whose connect works but whose received bytes stay flat fails with no traffic`() async throws {
        var plan = try plan(routes: ["10.0.0.0/8"])
        plan.budget = .seconds(15)
        let result = await run(plan, tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: FakeSelfTestProbes())
        #expect(!result.passed)
        #expect(result.traffic == .notApplicable(.splitTunnel) && result.fallback == .failed(.noTraffic))
    }

    @Test
    func `a split tunnel whose connect gets no answer fails with no traffic and a silent one with a timeout`() async throws {
        for (outcome, failure) in [(SelfTestProbeOutcome.noAnswer, SelfTestFailure.noTraffic), (.timedOut, .timedOut)] {
            var plan = try plan(routes: ["10.0.0.0/8"])
            plan.budget = .seconds(10)
            let probes = FakeSelfTestProbes()
            probes.onConnect = { _ in outcome }
            let tunnel = FakeSelfTestTunnel { read in SelfTestSample(lastHandshake: Self.handshake, rxBytes: UInt64(read) * 100) }
            let result = await run(plan, tunnel: tunnel, probes: probes)
            #expect(!result.passed && result.fallback == .failed(failure))
        }
    }

    @Test
    func `a reset from a DNS server that serves UDP only is a reached far side, and received bytes decide`() async throws {
        let probes = FakeSelfTestProbes()
        probes.onConnect = { _ in .refused }
        let growing = FakeSelfTestTunnel { read in SelfTestSample(lastHandshake: Self.handshake, rxBytes: 1000 + UInt64(read) * 100) }
        let passed = try await run(plan(routes: ["10.0.0.0/8"]), tunnel: growing, probes: probes)
        #expect(passed.passed && passed.fallback == .passed)
        var flat = try plan(routes: ["10.0.0.0/8"])
        flat.budget = .seconds(10)
        let failed = await run(flat, tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: probes)
        #expect(!failed.passed && failed.fallback == .failed(.noTraffic))
    }
}

/// Retries, budgets, probe time limits and the tunnel ending mid-test.
private extension SelfTestRunnerTests {
    @Test
    func `a handshake that arrives late passes after retries every five seconds`() async throws {
        let tunnel = FakeSelfTestTunnel { read in SelfTestSample(lastHandshake: read < 2 ? nil : Self.handshake, rxBytes: 1000) }
        let result = try await run(plan(), tunnel: tunnel, probes: FakeSelfTestProbes())
        #expect(result.passed)
        #expect(result.elapsedSeconds == 10)
    }

    @Test
    func `no handshake by the budget fails and leaves the later steps unattempted`() async throws {
        let probes = FakeSelfTestProbes()
        let tunnel = FakeSelfTestTunnel { _ in SelfTestSample(lastHandshake: nil, rxBytes: 0) }
        let result = try await run(plan(), tunnel: tunnel, probes: probes)
        #expect(result == SelfTestResult(
            handshake: .failed(.noHandshake), dns: .notApplicable(.notAttempted), traffic: .notApplicable(.notAttempted),
            fallback: .notApplicable(.notAttempted), elapsedSeconds: 120,
        ))
        #expect(!result.passed)
        #expect(probes.calls.resolves.isEmpty)
    }

    @Test
    func `the default budget is two minutes and a DNS server that never answers fails the DNS step`() async throws {
        let probes = FakeSelfTestProbes()
        probes.onResolve = { _ in .noAnswer }
        let result = try await run(plan(), tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: probes)
        #expect(result.handshake == .passed && result.dns == .failed(.dnsNoAnswer))
        #expect(result.traffic == .notApplicable(.notAttempted))
        #expect(result.elapsedSeconds == 120)
        #expect(probes.calls.resolves.count == 24) // Every five seconds: at 0, 5 ... 115; none at the deadline itself.
        #expect(probes.calls.heads.isEmpty)
    }

    @Test
    func `any well-formed reply passes DNS, even without an address, and the HEAD is then replaced by the fallback`() async throws {
        let probes = FakeSelfTestProbes()
        probes.onResolve = { _ in .addresses([]) } // REFUSED or NXDOMAIN from a split-DNS resolver.
        let tunnel = FakeSelfTestTunnel { read in SelfTestSample(lastHandshake: Self.handshake, rxBytes: 1000 + UInt64(read) * 50) }
        let result = try await run(plan(), tunnel: tunnel, probes: probes)
        #expect(result.passed && result.dns == .passed)
        #expect(result.traffic == .notApplicable(.noUsableAddress) && result.fallback == .passed)
        #expect(probes.calls.heads.isEmpty && probes.calls.connects.count == 1)
    }

    @Test
    func `a sinkhole answer is never the HEAD's target and the next usable address is`() async throws {
        let probes = FakeSelfTestProbes()
        probes.onResolve = { _ in .addresses(["0.0.0.0", "127.0.0.1", "169.254.1.1", "239.1.1.1", "17.253.144.10"]) }
        let result = try await run(plan(), tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: probes)
        #expect(result.passed)
        #expect(probes.calls.heads.map(\.address) == ["17.253.144.10"])
        let sinkhole = FakeSelfTestProbes()
        sinkhole.onResolve = { _ in .addresses(["0.0.0.0"]) }
        var plan = try plan()
        plan.budget = .seconds(5)
        let only = await run(plan, tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: sinkhole)
        #expect(only.traffic == .notApplicable(.noUsableAddress))
        #expect(sinkhole.calls.heads.isEmpty)
    }

    @Test
    func `an address outside the installed routes is a split tunnel even when AllowedIPs would cover it`() async throws {
        // A full tunnel with 17.0.0.0/8 excluded installs routes without it: the HEAD to 17.x would find no route.
        let probes = FakeSelfTestProbes()
        let routes = ["0.0.0.0/5", "8.0.0.0/7", "10.0.0.0/8", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/8", "18.0.0.0/7", "20.0.0.0/6"]
        let tunnel = FakeSelfTestTunnel { read in SelfTestSample(lastHandshake: Self.handshake, rxBytes: 1000 + UInt64(read) * 50) }
        let result = try await run(plan(routes: routes), tunnel: tunnel, probes: probes)
        #expect(result.traffic == .notApplicable(.splitTunnel) && probes.calls.heads.isEmpty)
    }

    @Test
    func `a step that passed stays passed while a later one is retried`() async throws {
        let probes = FakeSelfTestProbes()
        probes.onHead = { call in call < 2 ? .noAnswer : .success }
        let result = try await run(plan(), tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: probes)
        #expect(result.passed)
        #expect(probes.calls.resolves.count == 1) // DNS is not asked again once it answered.
        #expect(probes.calls.heads.count == 3)
        #expect(result.elapsedSeconds == 10)
    }

    @Test
    func `a probe that reports its own timeout fails the step as timed out`() async throws {
        var plan = try plan()
        plan.budget = .seconds(10)
        let probes = FakeSelfTestProbes()
        probes.onHead = { _ in .timedOut }
        let result = await run(plan, tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: probes)
        #expect(!result.passed && result.dns == .passed && result.traffic == .failed(.timedOut))
    }

    @Test
    func `a probe that never returns is cut off at its time limit and cannot outlast the budget`() async throws {
        var plan = try plan()
        plan.budget = .seconds(30); plan.probeTimeout = .milliseconds(50)
        let probes = FakeSelfTestProbes()
        probes.onHead = { _ in
            try? await Task.sleep(for: .seconds(3600)) // Ignores its own timeout; cancelled when the runner gives up.
            return .success
        }
        let result = await run(plan, tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: probes)
        #expect(!result.passed && result.dns == .passed && result.traffic == .failed(.timedOut))
        #expect(result.elapsedSeconds == 30)
        #expect(probes.calls.heads.count == 6) // At 0, 5 ... 25, each cut off and retried.
    }

    @Test
    func `a probe that ignores cancellation as well as its timeout is abandoned, not awaited`() async throws {
        var plan = try plan()
        plan.budget = .seconds(10); plan.probeTimeout = .milliseconds(50)
        let parked = Parked()
        let probes = FakeSelfTestProbes()
        probes.onHead = { _ in
            await parked.park() // Never returns by itself and is not cancellable.
            return .success
        }
        let result = await run(plan, tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: probes)
        #expect(!result.passed && result.traffic == .failed(.timedOut) && result.elapsedSeconds == 10)
        parked.release()
    }

    @Test
    func `a counter read that fails skips the pass and never ends the test`() async throws {
        let tunnel = FakeSelfTestTunnel(readings: { read in read < 3 ? .unreadable : .reading(Self.seen) })
        let result = try await run(plan(), tunnel: tunnel, probes: FakeSelfTestProbes())
        #expect(result.passed && result.elapsedSeconds == 15)
    }

    @Test
    func `counters that never read leave a timed-out handshake step, not a down tunnel`() async throws {
        var plan = try plan()
        plan.budget = .seconds(20)
        let probes = FakeSelfTestProbes()
        let result = await run(plan, tunnel: FakeSelfTestTunnel(readings: { _ in .unreadable }), probes: probes)
        #expect(!result.passed && result.handshake == .failed(.timedOut))
        #expect(probes.calls.resolves.isEmpty)
    }

    @Test
    func `the last probe's time limit is cut to what is left of the budget`() async throws {
        var plan = try plan()
        plan.budget = .seconds(12); plan.probeTimeout = .seconds(10)
        let probes = FakeSelfTestProbes()
        probes.onResolve = { _ in .noAnswer }
        _ = await run(plan, tunnel: FakeSelfTestTunnel { _ in Self.seen }, probes: probes, advancing: [.seconds(5), .seconds(2)])
        let timeouts = probes.calls.resolves.map(\.timeout)
        #expect(timeouts == [.seconds(10), .seconds(7), .seconds(2)])
    }

    @Test
    func `a tunnel that ends mid-test is reported as down at the step it ended under`() async throws {
        let tunnel = FakeSelfTestTunnel { read in read < 1 ? Self.seen : nil }
        let probes = FakeSelfTestProbes()
        probes.onResolve = { _ in .noAnswer }
        let result = try await run(plan(), tunnel: tunnel, probes: probes)
        #expect(!result.passed)
        #expect(result.handshake == .passed && result.dns == .failed(.tunnelDown))
    }

    @Test
    func `a tunnel that is gone before the first reading is down at the handshake`() async throws {
        let result = try await run(plan(), tunnel: FakeSelfTestTunnel { _ in nil }, probes: FakeSelfTestProbes())
        #expect(result == .tunnelDown())
        #expect(!result.passed)
    }

    @Test
    func `pass and fail follow the evidence rule, not a count of steps`() {
        func result(_ dns: SelfTestStepOutcome, _ traffic: SelfTestStepOutcome, _ fallback: SelfTestStepOutcome) -> SelfTestResult {
            SelfTestResult(handshake: .passed, dns: dns, traffic: traffic, fallback: fallback, elapsedSeconds: 1)
        }
        #expect(result(.passed, .passed, .notApplicable(.notNeeded)).passed)
        #expect(result(.passed, .notApplicable(.splitTunnel), .passed).passed)
        #expect(result(.notApplicable(.noDNS), .notApplicable(.noDNS), .passed).passed)
        // Only a full tunnel requires the HEAD: a split tunnel without its fallback evidence does not pass.
        #expect(!result(.passed, .notApplicable(.splitTunnel), .failed(.noTraffic)).passed)
        #expect(!result(.passed, .failed(.noTraffic), .notApplicable(.notNeeded)).passed)
        #expect(!result(.failed(.dnsNoAnswer), .notApplicable(.notAttempted), .notApplicable(.notAttempted)).passed)
        var noHandshake = result(.passed, .passed, .notApplicable(.notNeeded))
        noHandshake.handshake = .failed(.noHandshake)
        #expect(!noHandshake.passed)
    }
}
