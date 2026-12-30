// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// A full tunnel must pass a real HEAD through the tunnel (its name resolved by the daemon's own resolver when the tunnel has no
/// DNS), keepalive growth is never enough for it, and a cancelled run does not wait for any timer.
@Suite(.timeLimit(.minutes(1)))
private struct SelfTestFullTunnelTests {
    private static let handshake = Date(timeIntervalSince1970: 1_700_000_000)

    private func plan(routes: [String] = ["0.0.0.0/1", "128.0.0.0/1"], full: Bool = true) throws -> SelfTestPlan {
        var plan = try SelfTestPlan(interfaceIndex: 9, dnsServer: nil, routes: routes.map { try IPAddressRange($0) })
        plan.fullTunnel = full
        plan.budget = .seconds(20)
        return plan
    }

    /// Counters that grow on every reading: the keepalive evidence a weak test would accept.
    private let growing = FakeSelfTestTunnel { read in SelfTestSample(lastHandshake: handshake, rxBytes: 1000 + UInt64(read) * 100) }

    private final class Lookups: Sendable {
        private let state = Mutex<(hosts: [String], answers: [[String]])>(([], []))
        init(_ answers: [[String]]) { state.withLock { $0.answers = answers } }
        var hosts: [String] {
            state.withLock { $0.hosts }
        }

        /// Each call gets the next answer; the last one repeats.
        func lookup(_ host: String) -> [String] {
            state.withLock { value in
                value.hosts.append(host)
                return value.answers.count > value.hosts.count ? value.answers[value.hosts.count - 1] : value.answers.last ?? []
            }
        }
    }

    private func run(
        _ plan: SelfTestPlan, tunnel: FakeSelfTestTunnel, probes: FakeSelfTestProbes, lookups: Lookups?,
    ) async -> SelfTestResult {
        let clock = HostClock()
        let resolver: (@Sendable (String) async -> [String])? = lookups.map { lookups in { @Sendable host in lookups.lookup(host) } }
        let runner = SelfTestRunner(plan: plan, tunnel: tunnel, probes: probes, clock: clock, outsideResolver: resolver)
        return await driveSelfTestClock(clock) { await runner.run() }
    }

    @Test
    func `a full tunnel without DNS resolves outside, sends the HEAD through the tunnel and needs no keepalive growth`() async throws {
        let probes = FakeSelfTestProbes()
        let lookups = Lookups([["17.253.144.10"]])
        let flat = FakeSelfTestTunnel { _ in SelfTestSample(lastHandshake: Self.handshake, rxBytes: 1000) }
        let result = try await run(plan(), tunnel: flat, probes: probes, lookups: lookups)
        #expect(result.passed && result.traffic == .passed && result.dns == .notApplicable(.noDNS))
        #expect(result.fallback == .notApplicable(.notNeeded))
        #expect(lookups.hosts == ["captive.apple.com"])
        #expect(probes.calls.heads.map(\.address) == ["17.253.144.10"] && probes.calls.heads.allSatisfy { $0.index == 9 })
        // Nothing but the lookup used the daemon's own resolver: no probe asked a DNS server, no datagram was sent.
        #expect(probes.calls.resolves.isEmpty && probes.calls.datagrams.isEmpty && probes.calls.connects.isEmpty)
    }

    @Test
    func `keepalive growth alone never passes a full tunnel: a HEAD that fails fails the test`() async throws {
        let probes = FakeSelfTestProbes()
        probes.onHead = { _ in .timedOut }
        let result = try await run(plan(), tunnel: growing, probes: probes, lookups: Lookups([["17.253.144.10"]]))
        #expect(!result.passed && result.traffic == .failed(.timedOut) && result.fallback != .passed)
    }

    @Test
    func `a full tunnel whose name cannot be resolved outside fails too, with growth or without`() async throws {
        for lookups in [Lookups([[]]), Lookups([["0.0.0.0"]])] {
            let probes = FakeSelfTestProbes()
            let result = try await run(plan(), tunnel: growing, probes: probes, lookups: lookups)
            #expect(!result.passed && result.traffic == .failed(.noTraffic) && result.fallback != .passed)
            #expect(probes.calls.heads.isEmpty && probes.calls.datagrams.isEmpty)
        }
        let result = try await run(plan(), tunnel: growing, probes: FakeSelfTestProbes(), lookups: nil)
        #expect(!result.passed && result.traffic == .failed(.noTraffic))
    }

    @Test
    func `a lookup that fails at first is retried and the HEAD then passes`() async throws {
        let probes = FakeSelfTestProbes()
        let lookups = Lookups([[], ["17.253.144.10"]])
        let result = try await run(plan(), tunnel: growing, probes: probes, lookups: lookups)
        #expect(result.passed && lookups.hosts.count == 2 && probes.calls.heads.count == 1)
    }

    @Test
    func `a full tunnel whose only answer is carved out of the routes keeps the documented split fallback`() async throws {
        let probes = FakeSelfTestProbes()
        // A user exclusion removed 17.0.0.0/8: the host is outside the routes, so this tunnel is split for it.
        let routes = ["0.0.0.0/5", "8.0.0.0/7", "10.0.0.0/8", "128.0.0.0/1"]
        let result = try await run(plan(routes: routes), tunnel: growing, probes: probes, lookups: Lookups([["17.253.144.10"]]))
        #expect(result.passed && result.traffic == .notApplicable(.splitTunnel) && result.fallback == .passed)
        #expect(probes.calls.heads.isEmpty)
    }

    // MARK: - A full tunnel with a DNS server that gives no usable address (#220)

    /// A DNS server inside both installed IPv4 halves.
    private func planWithDNS(full: Bool = true) throws -> SelfTestPlan {
        var plan = try plan(full: full)
        plan.dnsServer = "10.77.0.1"
        return plan
    }

    @Test(arguments: [[], ["0.0.0.0"], ["127.0.0.1", "169.254.1.1"]])
    func `a DNS answer without a usable address never confirms a full tunnel, whatever the counters do`(answer: [String]) async throws {
        let probes = FakeSelfTestProbes()
        probes.onResolve = { _ in .addresses(answer) }
        probes.onConnect = { _ in .refused }
        let result = try await run(planWithDNS(), tunnel: growing, probes: probes, lookups: Lookups([["17.253.144.10"]]))
        #expect(!result.passed && result.dns == .passed)
        #expect(result.traffic == .failed(.noTraffic) && result.fallback != .passed)
        // Asked again on every pass of the 20 s budget; the DNS server's port 53 is no substitute for the HEAD.
        #expect(probes.calls.resolves.count == 4 && probes.calls.resolves.allSatisfy { $0.server == "10.77.0.1" })
        #expect(probes.calls.heads.isEmpty && probes.calls.connects.isEmpty)
    }

    @Test
    func `a usable answer after an empty one passes a full tunnel only with its HEAD`() async throws {
        for (head, passes) in [(SelfTestProbeOutcome.success, true), (.timedOut, false)] {
            let probes = FakeSelfTestProbes()
            // The second lookup gets no reply: the first one still counts as the DNS round trip.
            probes.onResolve = { call in
                switch call {
                case 0: .addresses([])
                case 1: .noAnswer
                default: .addresses(["17.253.144.10"])
                }
            }
            probes.onHead = { _ in head }
            let result = try await run(planWithDNS(), tunnel: growing, probes: probes, lookups: nil)
            #expect(result.passed == passes && result.dns == .passed)
            #expect(probes.calls.resolves.count == 3 && probes.calls.heads.first?.address == "17.253.144.10")
            #expect(probes.calls.connects.isEmpty)
        }
    }

    @Test
    func `split DNS and an excluded target keep the documented fallback`() async throws {
        let empty = FakeSelfTestProbes()
        empty.onResolve = { _ in .addresses([]) }
        empty.onConnect = { _ in .refused }
        let split = try await run(planWithDNS(full: false), tunnel: growing, probes: empty, lookups: nil)
        #expect(split.passed && split.traffic == .notApplicable(.noUsableAddress) && split.fallback == .passed)
        // Also with every route in the tunnel: the server need not know the test's host.
        var domains = try planWithDNS()
        domains.splitDNS = true
        let forDomains = await run(domains, tunnel: growing, probes: empty, lookups: nil)
        #expect(forDomains.passed && forDomains.traffic == .notApplicable(.noUsableAddress) && forDomains.fallback == .passed)

        // 17.0.0.0/8 is carved out of a full tunnel: the answer is usable but deliberately not routed.
        let probes = FakeSelfTestProbes()
        probes.onResolve = { _ in .addresses(["17.253.144.10"]) }
        var plan = try plan(routes: ["0.0.0.0/5", "8.0.0.0/7", "10.0.0.0/8", "128.0.0.0/1"])
        plan.dnsServer = "10.77.0.1"
        let excluded = await run(plan, tunnel: growing, probes: probes, lookups: nil)
        #expect(excluded.passed && excluded.traffic == .notApplicable(.splitTunnel) && excluded.fallback == .passed)
        #expect(probes.calls.resolves.count == 1 && probes.calls.heads.isEmpty)
    }

    @Test
    func `a split tunnel without DNS keeps the keepalive fallback and never asks the daemon's resolver`() async throws {
        let probes = FakeSelfTestProbes()
        let lookups = Lookups([["17.253.144.10"]])
        let result = try await run(plan(routes: ["10.0.0.0/8"], full: false), tunnel: growing, probes: probes, lookups: lookups)
        #expect(result.passed && result.fallback == .passed && result.traffic == .notApplicable(.noDNS))
        #expect(lookups.hosts.isEmpty && probes.calls.heads.isEmpty)
    }

    @Test
    func `a full tunnel that ends mid-test is down at its traffic step`() async throws {
        let tunnel = FakeSelfTestTunnel { read in
            read < 1 ? SelfTestSample(lastHandshake: Self.handshake, rxBytes: 1000) : nil
        }
        let probes = FakeSelfTestProbes()
        probes.onHead = { _ in .timedOut }
        let result = try await run(plan(), tunnel: tunnel, probes: probes, lookups: Lookups([["17.253.144.10"]]))
        #expect(result.handshake == .passed && result.traffic == .failed(.tunnelDown) && result.fallback != .passed)
    }

    // MARK: - Cancellation

    // No test here reads a wall clock. "At once" is proved by returning at all while every timer is one that never fires (a
    // sleep that only a cancellation ends, or a manual clock nobody advances); the suite's time limit is the backstop.

    /// A task that starts only once released, so a test can cancel it first without spinning on `Task.isCancelled`.
    private func startedAfterCancel<T: Sendable>(_ body: @escaping @Sendable () async -> T)
        -> (task: Task<T, Never>, go: @Sendable () -> Void)
    {
        let (stream, latch) = AsyncStream<Void>.makeStream()
        let task = Task { () -> T in
            for await _ in stream {}
            return await body()
        }
        return (task, { latch.finish() })
    }

    @Test
    func `a race started by an already cancelled caller answers at once instead of waiting for its timer`() async {
        let gate = Parked()
        let (task, go) = startedAfterCancel { () -> String in
            // The timer would run for an hour: only an unwaited timer lets this return.
            await raceAgainstLimit(.seconds(3600), sleep: { try await Task.sleep(for: $0) }, otherwise: "limit") {
                await gate.park(); return "body"
            }
        }
        task.cancel()
        go()
        #expect(await task.value == "limit")
        gate.release()
    }

    @Test
    func `a cancelled run returns at once and probes nothing`() async throws {
        let gate = Parked()
        let probes = FakeSelfTestProbes()
        probes.onHead = { _ in await gate.park(); return .success }
        let runner = try SelfTestRunner(
            plan: plan(), tunnel: growing, probes: probes, clock: HostClock(), outsideResolver: { _ in ["17.253.144.10"] },
        )
        let (task, go) = startedAfterCancel { await runner.run() }
        task.cancel()
        go()
        let result = await task.value
        #expect(!result.passed)
        #expect(probes.calls.heads.isEmpty && probes.calls.resolves.isEmpty)
        gate.release()
    }

    @Test
    func `a run cancelled while a probe hangs returns without waiting for the probe's limit`() async throws {
        let gate = Parked()
        let (entered, enteredSink) = AsyncStream<Void>.makeStream()
        let probes = FakeSelfTestProbes()
        probes.onHead = { _ in enteredSink.yield(); await gate.park(); return .success }
        let runner = try SelfTestRunner(
            plan: plan(), tunnel: growing, probes: probes, clock: HostClock(), outsideResolver: { _ in ["17.253.144.10"] },
        )
        let task = Task { await runner.run() }
        _ = await entered.first { _ in true } // The HEAD is in flight, parked; its real-time limit is ten seconds.
        task.cancel()
        _ = await task.value
        gate.release()
    }
}
