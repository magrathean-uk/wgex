// SPDX-License-Identifier: MIT

import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXUI

/// Time that only moves when the runner sleeps, so a two-minute budget costs nothing.
private final class FakeClock: IOSSelfTestClock {
    private let value = Mutex(Duration.zero)
    var now: Duration { value.withLock { $0 } }
    func sleep(for duration: Duration) async throws { value.withLock { $0 += duration } }
}

/// Answers a script of readings, then repeats the last one.
private final class FakeTunnel: IOSSelfTestTunnel {
    private let script: Mutex<[IOSSelfTestReading]>
    init(_ script: [IOSSelfTestReading]) { self.script = Mutex(script) }
    func sample() async -> IOSSelfTestReading {
        script.withLock { $0.count > 1 ? $0.removeFirst() : $0[0] }
    }
}

private final class FakeProbes: IOSSelfTestProbing {
    private let log = Mutex<[String]>([])
    let dns: IOSSelfTestProbeOutcome
    let head: IOSSelfTestProbeOutcome
    let found: [String]
    init(
        dns: IOSSelfTestProbeOutcome = .success, head: IOSSelfTestProbeOutcome = .success, found: [String] = ["198.51.100.7"],
    ) {
        self.dns = dns; self.head = head; self.found = found
    }

    var calls: [String] { log.withLock { $0 } }
    func resolve(host _: String, server _: String, timeout _: Duration) async -> IOSSelfTestProbeOutcome {
        log.withLock { $0.append("dns") }; return dns
    }

    func addresses(host _: String, timeout _: Duration) async -> [String] { found }

    func head(host _: String, address _: String, timeout _: Duration) async -> IOSSelfTestProbeOutcome {
        log.withLock { $0.append("head") }; return head
    }

    func nudge(address _: String) async { log.withLock { $0.append("nudge") } }
}

/// A quiet tunnel as the engine runs it: no handshake until something is sent, then the peer's keepalive answers each datagram.
private final class QuietTunnel: IOSSelfTestTunnel {
    private let probes: FakeProbes
    private let handshake: Date
    init(probes: FakeProbes, handshake: Date) { self.probes = probes; self.handshake = handshake }
    func sample() async -> IOSSelfTestReading {
        let sent = probes.calls.count(where: { $0 == "nudge" })
        return .reading(IOSSelfTestSample(lastHandshake: sent == 0 ? nil : handshake, rxBytes: sent == 0 ? 0 : 92 + UInt64(sent) * 32))
    }
}

private struct IOSFirstConnectTests {
    private let start = Date(timeIntervalSince1970: 10000)
    private let id = UUID(), other = UUID()

    private func fresh(rx: UInt64 = 100) -> IOSSelfTestReading {
        .reading(IOSSelfTestSample(lastHandshake: start + 5, rxBytes: rx))
    }

    /// Readings whose received bytes grow every time the tunnel is asked.
    private var growing: [IOSSelfTestReading] { (0 ..< 40).map { fresh(rx: 100 + UInt64($0) * 50) } }

    private func run(
        _ readings: [IOSSelfTestReading], probes: FakeProbes = FakeProbes(), full: Bool = true, dns: String? = "10.0.0.1",
    ) async -> (IOSSelfTestResult, [String]) {
        let plan = IOSSelfTestPlan(dnsServer: dns, fullTunnel: full, nudgeTarget: "192.0.2.1", connectionStart: start)
        let runner = IOSSelfTestRunner(plan: plan, tunnel: FakeTunnel(readings), probes: probes, clock: FakeClock())
        let result = await runner.run { _ in }
        return (result, probes.calls)
    }

    // MARK: The checks

    @Test func `A full tunnel passes on a fresh handshake, a DNS answer and an HTTPS reply`() async {
        let (result, calls) = await run(growing)
        #expect(result == .passed)
        #expect(calls == ["dns", "head"])
    }

    @Test func `A web reply that brought nothing through the tunnel is not a pass`() async {
        let (result, calls) = await run([fresh()])
        guard case let .failed(cause, progress) = result else { Issue.record("expected a failure"); return }
        #expect(cause == .noTraffic && progress.traffic == .failed(.noTraffic) && calls.contains("head"))
    }

    @Test func `A handshake from before this connection never passes and the test ends at the budget`() async {
        let stale = IOSSelfTestReading.reading(IOSSelfTestSample(lastHandshake: start - 30, rxBytes: 9))
        let (result, calls) = await run([stale])
        guard case let .failed(cause, progress) = result else { Issue.record("expected a failure, got \(result)"); return }
        #expect(cause == .noHandshake && progress.handshake == .failed(.noHandshake))
        #expect(calls.count > 1 && calls.allSatisfy { $0 == "nudge" }, "only the datagram that makes the engine handshake is sent")
        #expect(progress.elapsedSeconds >= 115 && progress.elapsedSeconds <= 125, "about two minutes")
    }

    @Test func `A full tunnel is never passed on keepalive growth alone`() async {
        let (result, _) = await run(growing, probes: FakeProbes(head: .noAnswer))
        guard case let .failed(cause, progress) = result else { Issue.record("expected a failure"); return }
        #expect(cause == .noTraffic && progress.traffic == .failed(.noTraffic) && progress.fallback == .skipped(.notNeeded))
    }

    @Test func `A DNS server that never answers fails the test with the DNS cause`() async {
        let (result, calls) = await run([fresh()], probes: FakeProbes(dns: .noAnswer))
        guard case let .failed(cause, _) = result else { Issue.record("expected a failure"); return }
        #expect(cause == .dnsNoAnswer)
        #expect(!calls.contains("head"), "the web request waits for DNS")
    }

    @Test func `A step that passed stays passed while a later one is retried`() async {
        let probes = FakeProbes(head: .noAnswer)
        _ = await run([fresh()], probes: probes)
        #expect(probes.calls.filter { $0 == "dns" }.count == 1, "DNS is not asked again after it passed")
        #expect(probes.calls.filter { $0 == "head" }.count > 1)
    }

    @Test func `A tunnel without a DNS server skips that step and still needs the web request`() async {
        let (result, calls) = await run(growing, dns: nil)
        #expect(result == .passed && calls == ["head"])
    }

    @Test func `A split tunnel sends no web request and needs received data instead`() async {
        let grew = await run([fresh(rx: 100), fresh(rx: 400)], full: false)
        #expect(grew.0 == .passed && !grew.1.contains("head"))
        let idle = await run([fresh(rx: 100)], full: false)
        guard case let .failed(cause, progress) = idle.0 else { Issue.record("expected a failure"); return }
        #expect(cause == .noTraffic && progress.traffic == .skipped(.splitTunnel))
    }

    @Test func `A split tunnel counts the DNS reply in the last pass of the budget`() async {
        let readings = [IOSSelfTestReading](repeating: .unreadable, count: 23) + [fresh(rx: 100), fresh(rx: 400)]
        let (result, calls) = await run(readings, full: false)
        #expect(result == .passed)
        #expect(calls == ["dns"])
    }

    @Test func `A quiet split tunnel without DNS handshakes on the test's own datagram and passes`() async throws {
        let plan = try IOSSelfTestPlan(profile: profile(dns: [], routes: ["192.168.1.0/24"]), connectionStart: start)
        #expect(plan.nudgeTarget == "192.168.1.1" && !plan.fullTunnel)
        let probes = FakeProbes()
        let runner = IOSSelfTestRunner(
            plan: plan, tunnel: QuietTunnel(probes: probes, handshake: start + 5), probes: probes, clock: FakeClock(),
        )
        let result = await runner.run { _ in }
        #expect(result == .passed)
        #expect(probes.calls == ["nudge", "nudge"])
    }

    @Test func `A tunnel that ends mid-test fails under the step it ended in`() async {
        let (result, _) = await run([fresh(), .gone], probes: FakeProbes(head: .noAnswer))
        guard case let .failed(cause, progress) = result else { Issue.record("expected a failure"); return }
        #expect(cause == .tunnelDown && progress.traffic == .failed(.tunnelDown) && progress.handshake == .passed)
    }

    @Test func `A provider that does not answer is skipped, not counted against the tunnel`() async {
        let (result, _) = await run([.unreadable, .unreadable] + growing)
        #expect(result == .passed)
    }

    @Test func `Cancelling the test judges nothing`() async {
        let probes = FakeProbes(head: .noAnswer)
        let plan = IOSSelfTestPlan(dnsServer: nil, fullTunnel: true, nudgeTarget: nil, connectionStart: start)
        let runner = IOSSelfTestRunner(plan: plan, tunnel: FakeTunnel([fresh()]), probes: probes, clock: FakeClock())
        let task = Task { await runner.run { _ in } }
        task.cancel()
        #expect(await task.value == .interrupted)
    }

    // MARK: What the owner does

    @Test func `Only a pass is recorded, a failure always disconnects, an interruption leaves it for later`() {
        #expect(IOSSelfTestVerdict(.passed) == .recordPass)
        #expect(IOSSelfTestVerdict(.failed(.timedOut, IOSSelfTestProgress())) == .disconnectAndWarn(.timedOut))
        #expect(IOSSelfTestVerdict(.interrupted) == .leaveForLater)
    }

    private func progress(_ imported: [UUID] = [], stopped: Bool = false) -> IOSMigrationProgress {
        var progress = IOSMigrationProgress(existing: [other])
        progress.complete()
        if stopped { progress.stop() }
        return progress
    }

    private func tunnelToTest(
        _ progress: IOSMigrationProgress?, running: UUID? = nil, foreground: Bool = true, current: Bool = true,
        start: Date? = Date(timeIntervalSince1970: 1),
    ) -> UUID? {
        IOSSelfTestGate.tunnelToTest(
            progress: progress, runningID: running ?? id, isActive: true, reportIsCurrent: current,
            inForeground: foreground, connectionStart: start, knownIDs: [id, other],
        )
    }

    @Test func `A migrated tunnel is tested once it is connected, and again after every return to the foreground`() {
        #expect(tunnelToTest(progress()) == id)
        #expect(tunnelToTest(progress(), foreground: false) == nil, "a suspended app cannot probe")
        #expect(tunnelToTest(progress()) == id, "back in the foreground the same inputs start the test again")
    }

    @Test func `Tunnels that were already there, a passed tunnel and a stopped run are never tested`() {
        #expect(tunnelToTest(progress(), running: other) == nil)
        var passed = progress()
        passed.passedSelfTest(id)
        #expect(tunnelToTest(passed) == nil)
        #expect(tunnelToTest(progress(stopped: true)) == nil)
        #expect(tunnelToTest(nil) == nil)
        #expect(tunnelToTest(progress(), current: false) == nil)
        #expect(tunnelToTest(progress(), start: nil) == nil)
    }

    @Test func `A tunnel added after a finished run is not one it brought in`() throws {
        var run = IOSMigrationProgress(existing: [])
        run.answer(.wireGuardApp)
        run.moved(to: .killSwitch)
        run.finishLater()
        run.added(other)
        #expect(run.selfTestDue(for: other), "added while setup waits: part of the move")
        run.complete()
        run.added(id)
        let relaunched = try JSONDecoder().decode(IOSMigrationProgress.self, from: JSONEncoder().encode(run))
        #expect(tunnelToTest(relaunched) == nil)
        #expect(relaunched.imported(in: [other, id]) == [other])
        run.passedSelfTest(other)
        #expect(run.suggestsCleanup(connectedID: other, knownIDs: [other, id]), "not held up by the later tunnel")
    }

    @Test func `A failed or interrupted test leaves the tunnel due and the kill switch unsaved`() throws {
        var run = progress()
        run.chooseKillSwitch(true, imported: [id])
        #expect(run.selfTestDue(for: id))
        let observation = IOSMigrationKillSwitch.Observation(profileID: id, isActive: true, reportIsCurrent: true, handshake: start + 1)
        func due(untested: Set<UUID>) -> UUID? {
            IOSMigrationKillSwitch.due(
                pending: run.killSwitchPending, untested: untested, observation: observation,
                connectionStart: start, attempted: [], knownIDs: [id],
            )
        }
        #expect(due(untested: [id]) == nil, "never armed under a test that may fail")
        run.passedSelfTest(id)
        #expect(due(untested: []) == id)
        let decoded = try JSONDecoder().decode(IOSMigrationProgress.self, from: JSONEncoder().encode(run))
        #expect(decoded.selfTestPassed == [id], "a pass survives a relaunch")
    }

    // MARK: Plan and DNS

    private func profile(dns: [String], routes: [String], policy: DNSPolicy = .tunnelAll) throws -> TunnelProfile {
        var profile = TunnelProfile(name: "Fixture")
        profile.interface.dns = try dns.map { try DNSServer($0) }
        profile.peers = try [PeerConfiguration(publicKey: profile.interface.publicKey, allowedIPs: routes.map { try IPAddressRange($0) })]
        profile.protection.dnsPolicy = policy
        return profile
    }

    @Test func `The plan asks only a DNS server the tunnel routes, and knows a full tunnel`() throws {
        let full = try IOSSelfTestPlan(profile: profile(dns: ["10.0.0.1"], routes: ["0.0.0.0/0", "::/0"]), connectionStart: start)
        #expect(full.dnsServer == "10.0.0.1" && full.fullTunnel)
        let split = try IOSSelfTestPlan(profile: profile(dns: ["10.0.0.1"], routes: ["10.0.0.0/24"]), connectionStart: start)
        #expect(split.dnsServer == "10.0.0.1" && !split.fullTunnel)
        let outside = try IOSSelfTestPlan(profile: profile(dns: ["1.1.1.1"], routes: ["10.0.0.0/24"]), connectionStart: start)
        #expect(outside.dnsServer == nil, "a server outside the routes is reached without the tunnel")
        let system = try IOSSelfTestPlan(
            profile: profile(dns: ["10.0.0.1"], routes: ["0.0.0.0/0"], policy: .systemDefault), connectionStart: start,
        )
        #expect(system.dnsServer == nil)
        #expect(full.host == "captive.apple.com" && full.budget == .seconds(120) && full.retryInterval == .seconds(5))
    }

    @Test func `A full tunnel written as two halves must pass the web request like any other`() async throws {
        let halves = try profile(dns: ["10.0.0.1"], routes: ["0.0.0.0/1", "128.0.0.0/1"])
        #expect(IOSSelfTestPlan(profile: halves, connectionStart: start).fullTunnel)
        #expect(await test(halves, growing, found: ["198.51.100.7"]).1 == ["dns", "head"])
    }

    @Test func `The datagram goes to a host of the first route, never to this device's own address`() throws {
        var split = try profile(dns: [], routes: ["10.8.0.0/24"])
        #expect(IOSSelfTestPlan(profile: split, connectionStart: start).nudgeTarget == "10.8.0.1")
        split.interface.addresses = try ["10.8.0.1/24"].map { try IPAddressRange($0) }
        #expect(IOSSelfTestPlan(profile: split, connectionStart: start).nudgeTarget == "10.8.0.2")
        split.interface.addresses = []
        split.peers[0].allowedIPs = try [IPAddressRange("203.0.113.4/32")]
        #expect(IOSSelfTestPlan(profile: split, connectionStart: start).nudgeTarget == "203.0.113.4")
        split.peers[0].allowedIPs = []
        #expect(IOSSelfTestPlan(profile: split, connectionStart: start).nudgeTarget == nil)
        // The preferred documentation addresses are passed over too when they are this device's own.
        split.interface.addresses = try ["192.0.2.1/32", "2001:db8::1/128"].map { try IPAddressRange($0) }
        split.peers[0].allowedIPs = try [IPAddressRange("192.0.2.0/24")]
        #expect(IOSSelfTestPlan(profile: split, connectionStart: start).nudgeTarget == "192.0.2.2")
        split.peers[0].allowedIPs = try [IPAddressRange("2001:db8::/64")]
        #expect(IOSSelfTestPlan(profile: split, connectionStart: start).nudgeTarget == "2001:db8::2")
        for own in ["192.0.2.1/32", "2001:db8::1/128"] {
            split.peers[0].allowedIPs = try [IPAddressRange(own)]
            #expect(IOSSelfTestPlan(profile: split, connectionStart: start).nudgeTarget == nil)
        }
    }

    private func test(
        _ profile: TunnelProfile, _ readings: [IOSSelfTestReading], found: [String],
    ) async -> (IOSSelfTestResult, [String]) {
        let probes = FakeProbes(found: found)
        let runner = IOSSelfTestRunner(
            plan: IOSSelfTestPlan(profile: profile, connectionStart: start),
            tunnel: FakeTunnel(readings), probes: probes, clock: FakeClock(),
        )
        let result = await runner.run { _ in }
        return (result, probes.calls)
    }
}

private extension IOSFirstConnectTests {
    @Test func `With IPv6 allowed outside, the web request goes to an IPv4 address or not at all`() async throws {
        var profile = try profile(dns: ["10.0.0.1"], routes: ["0.0.0.0/0"])
        profile.protection.ipv6Policy = .allowOutside
        #expect(await test(profile, growing, found: ["198.51.100.7"]).1.contains("head"))
        #expect(await !test(profile, growing, found: ["2001:db8::7"]).1.contains("head"))
    }

    @Test func `An exclusion that covers the test host skips the web request and needs received data`() async throws {
        var profile = try profile(dns: ["10.0.0.1"], routes: ["0.0.0.0/0"])
        profile.exclusions = try TunnelExclusions(entries: ["198.51.100.0/24"])
        let grew = await test(profile, growing, found: ["198.51.100.7"])
        #expect(grew.0 == .passed && !grew.1.contains("head"))
        let idle = await test(profile, [fresh()], found: ["198.51.100.7"])
        guard case let .failed(cause, progress) = idle.0 else { Issue.record("expected a failure"); return }
        #expect(cause == .noTraffic && progress.traffic == .skipped(.splitTunnel))
        #expect(await test(profile, growing, found: ["203.0.113.7"]).1.contains("head"), "another address stays in the tunnel")
        // Force all traffic makes the system ignore exclusions, so the request is made.
        profile.protection.killSwitch = true
        #expect(await test(profile, growing, found: ["198.51.100.7"]).1.contains("head"))
    }

    @Test func `An excluded DNS server is not asked, and an excluded test host makes no full tunnel`() throws {
        var profile = try profile(dns: ["10.0.0.1"], routes: ["0.0.0.0/0"])
        profile.exclusions = try TunnelExclusions(entries: ["10.0.0.0/8", "captive.apple.com"])
        let plan = IOSSelfTestPlan(profile: profile, connectionStart: start)
        #expect(plan.dnsServer == nil && !plan.fullTunnel)
    }

    @Test func `An IPv6 DNS server the tunnel routes is asked, so an idle IPv6-only tunnel can pass`() async throws {
        var profile = try profile(dns: ["fd00::1"], routes: ["fd00::/64"])
        profile.interface.addresses = try ["fd00::2/128"].map { try IPAddressRange($0) }
        #expect(IOSSelfTestPlan(profile: profile, connectionStart: start).dnsServer == "fd00::1")
        let (result, calls) = await test(profile, growing, found: [])
        #expect(result == .passed && calls == ["dns"])
    }

    @Test func `An IPv6-only tunnel that also routes IPv4 is judged over IPv6, not by a request nothing answers`() async throws {
        var profile = try profile(dns: ["10.0.0.1", "fd00::1"], routes: ["0.0.0.0/0", "::/0"])
        profile.interface.addresses = try ["fd00::2/128"].map { try IPAddressRange($0) }
        let plan = IOSSelfTestPlan(profile: profile, connectionStart: start)
        #expect(plan.dnsServer == "fd00::1" && !plan.fullTunnel && plan.nudgeTarget == "2001:db8::1")
        let asked = await test(profile, growing, found: ["198.51.100.7"])
        #expect(asked.0 == .passed && asked.1 == ["dns"])
        profile.interface.dns = []
        let nudged = await test(profile, [fresh(), fresh(rx: 200)], found: ["198.51.100.7"])
        #expect(nudged.0 == .passed && nudged.1 == ["nudge"])
    }

    @Test func `An IPv6 DNS server that is excluded, not routed or behind a placeholder address is not asked`() throws {
        var profile = try profile(dns: ["fd00::1"], routes: ["0.0.0.0/0", "::/0"])
        profile.interface.addresses = try ["10.8.0.2/32"].map { try IPAddressRange($0) }
        #expect(IOSSelfTestPlan(profile: profile, connectionStart: start).dnsServer == nil, "only a placeholder IPv6 address")
        profile.interface.addresses = try ["10.8.0.2/32", "fd00::2/128"].map { try IPAddressRange($0) }
        #expect(IOSSelfTestPlan(profile: profile, connectionStart: start).dnsServer == "fd00::1")
        profile.exclusions = try TunnelExclusions(entries: ["fd00::1/128"])
        #expect(IOSSelfTestPlan(profile: profile, connectionStart: start).dnsServer == nil, "excluded")
        profile.exclusions = .empty
        profile.peers[0].allowedIPs = try ["0.0.0.0/0", "fd01::/64"].map { try IPAddressRange($0) }
        #expect(IOSSelfTestPlan(profile: profile, connectionStart: start).dnsServer == nil, "outside the routes")
    }

    @Test func `The query asks for the A record of the test host and only its own answer counts`() throws {
        let query = try #require(IOSSelfTestDNS.query(host: "captive.apple.com", id: 0x1234))
        #expect(Array(query.prefix(4)) == [0x12, 0x34, 0x01, 0x00] && query.suffix(4) == [0, 1, 0, 1])
        var reply = query; reply[2] = 0x81; reply[3] = 0x83
        #expect(IOSSelfTestDNS.isReply(reply, to: query), "a refusal still proves the round trip")
        reply[1] = 0x35
        #expect(!IOSSelfTestDNS.isReply(reply, to: query), "another query's answer is not ours")
        #expect(!IOSSelfTestDNS.isReply(query, to: query), "the query itself is not a reply")
        #expect(IOSSelfTestDNS.query(host: "bad..name", id: 1) == nil)
    }

    // MARK: Copy

    @Test func `The failure copy names the cause, says WGEX disconnected, and gives the three steps back`() {
        let message = PlatformStrings.selfTestFailureMessage(.noHandshake, disconnected: true, fromWireGuard: true)
        #expect(message.contains("no handshake with the server") && message.contains("WGEX disconnected"))
        #expect(message.contains("kill switch stays off"))
        for (index, step) in PlatformStrings.migrationReturnSteps.enumerated() {
            #expect(message.contains("\(index + 1). \(step)"))
        }
        let other = PlatformStrings.selfTestFailureMessage(.noHandshake, disconnected: true, fromWireGuard: false)
        #expect(other.contains("no handshake with the server") && !other.contains("WireGuard"), "no way back to an app never used")
        let stuck = PlatformStrings.selfTestFailureMessage(.timedOut, disconnected: false, fromWireGuard: true)
        #expect(stuck.contains("could not disconnect") && !stuck.contains("WGEX disconnected."))
        #expect(Set(IOSSelfTestFailure.allCases.map(PlatformStrings.selfTestCause)).count == IOSSelfTestFailure.allCases.count)
    }

    @Test func `The rows say which evidence was used and never show a skipped step as passed`() {
        var split = IOSSelfTestProgress()
        split.handshake = .passed; split.dns = .skipped(.noDNS); split.traffic = .skipped(.splitTunnel); split.fallback = .passed
        let rows = PlatformStrings.selfTestRows(split)
        #expect(rows.count == 4 && rows[2].state.hasPrefix("Skipped"))
        // The tunnel may have a DNS server that is not asked: the row must not deny it.
        #expect(rows[1].state == "Skipped: no DNS server to test through this tunnel")
        var full = IOSSelfTestProgress()
        full.handshake = .passed; full.dns = .passed; full.traffic = .failed(.noTraffic)
        let fullRows = PlatformStrings.selfTestRows(full)
        #expect(fullRows.count == 3 && fullRows[2].state == "Failed")
    }
}
