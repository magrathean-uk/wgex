// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// The self-test through the controller: bound to the armed cutover trial, reading the connected tunnel through reasserts, and
/// ending only that trial, as an abort, when it fails (docs/design/migration.md sections 4.2 and 4.3).
@Suite(.timeLimit(.minutes(1)))
private struct SelfTestControllerTests {
    private static let uid = ControllerHarness.uid

    private struct Rig {
        let harness: ControllerHarness
        let probes: FakeSelfTestProbes
        let trial: UUID
        let generation: Generation
    }

    private func peer(handshake: Bool, rx: UInt64 = 1000) throws -> PeerStatistics {
        try PeerStatistics(
            publicKey: ControllerHarness.publicKey(keyFile: "client2.key"), endpoint: nil,
            lastHandshake: handshake ? Date(timeIntervalSince1970: 1_700_000_000) : nil, rxBytes: rx, txBytes: 10, persistentKeepalive: nil,
        )
    }

    /// A tunnel connected as an armed cutover trial, with the engine reporting the given handshake.
    private func trial(
        handshake: Bool, probes: FakeSelfTestProbes = FakeSelfTestProbes(), profile: ((inout TunnelProfile) throws -> Void)? = nil,
    ) async throws -> Rig {
        let harness = try ControllerHarness(selfTestProbes: probes)
        try await harness.install()
        if let profile {
            var edited = harness.profile
            try profile(&edited)
            try await harness.registry.installProfile(edited, expectedRevision: 1, connectionUID: Self.uid)
        }
        let generation = try await harness.controller.startCutover(
            profileID: harness.profile.id, connectionUID: Self.uid, confirmWithin: 600, secrets: ControllerHarness.bundle(),
        )
        try await harness.ports.engine?.setPeers([peer(handshake: handshake)])
        return try Rig(harness: harness, probes: probes, trial: #require(harness.journal.snapshot().cutover?.id), generation: generation)
    }

    private func ask(
        _ rig: Rig, seconds: Int = 10, uid: UInt32 = uid, trial: UUID?? = nil, generation: Generation?? = nil,
    ) async throws -> SelfTestResult {
        try await rig.harness.controller.runSelfTest(
            connectionUID: uid, deadlineSeconds: seconds, onlyTrial: trial ?? rig.trial, expectedGeneration: generation ?? rig.generation,
        )
    }

    /// Asks and answers every five-second retry the runner waits on.
    private func test(_ rig: Rig, seconds: Int = 10, uid: UInt32 = uid) async throws -> SelfTestResult {
        let task = Task { try await ask(rig, seconds: seconds, uid: uid) }
        let driver = Task {
            for await duration in rig.harness.clock.sleeps where duration == .seconds(5) {
                rig.harness.clock.advance(duration)
            }
        }
        defer { driver.cancel() }
        return try await task.value
    }

    private func assertRolledBack(_ harness: ControllerHarness) async {
        #expect(await harness.controller.status.cutover == .rolledBack(reason: .aborted))
        #expect(await harness.controller.status.protection == .unprotected)
        #expect(harness.journal.snapshot().intent == nil)
        #expect(harness.journal.snapshot().pfToken == nil)
        #expect(harness.journal.snapshot().pfPolicy == .disconnected)
        #expect(await harness.ports.ownedRoutes().isEmpty)
        #expect(await harness.ports.dnsItems.isEmpty)
        #expect(await harness.controller.engines.isEmpty)
    }

    private func assertStillUp(_ harness: ControllerHarness) async {
        #expect(await harness.controller.status.protection == .protected)
        #expect(harness.journal.snapshot().intent != nil)
        #expect(await !harness.controller.engines.isEmpty)
    }

    // MARK: - Pass and failure

    @Test
    func `a passing test reads the engine's counters, uses the profile's DNS and the installed routes and leaves the trial to confirm`(
    ) async throws {
        let rig = try await trial(handshake: true)
        let result = try await test(rig)
        #expect(result.passed && !result.disconnected)
        #expect(rig.probes.calls.resolves.map(\.server) == ["10.77.0.1"])
        #expect(rig.probes.calls.heads.map(\.address) == ["17.253.144.10"]) // The fixture routes 0.0.0.0/0: a full tunnel.
        await assertStillUp(rig.harness)
        #expect(await rig.harness.controller.cutoverIsArmed)
        try await rig.harness.controller.confirmCutover(connectionUID: Self.uid)
        #expect(await rig.harness.controller.status.cutover == .confirmed)
    }

    @Test
    func `a failed test rolls the trial back as an abort, says so, and the connect that follows is admitted`() async throws {
        let rig = try await trial(handshake: false)
        let result = try await test(rig)
        #expect(!result.passed && result.handshake == .failed(.noHandshake) && result.disconnected)
        await assertRolledBack(rig.harness)
        let started = try await rig.harness.start()
        #expect(started > rig.generation)
        #expect(await rig.harness.controller.status.phase == .active(started))
    }

    @Test
    func `a DNS that never answers also rolls the trial back`() async throws {
        let probes = FakeSelfTestProbes()
        probes.onResolve = { _ in .noAnswer }
        let rig = try await trial(handshake: true, probes: probes)
        let result = try await test(rig)
        #expect(result.handshake == .passed && result.dns == .failed(.dnsNoAnswer) && result.disconnected)
        await assertRolledBack(rig.harness)
    }

    @Test
    func `a root client's failed test rolls the trial back instead of erroring after the fact`() async throws {
        let rig = try await trial(handshake: false)
        let result = try await test(rig, uid: 0)
        #expect(!result.passed && result.disconnected)
        await assertRolledBack(rig.harness)
    }
}

/// The request is bound to the armed trial and the tunnel's generation (a request outside them tests and ends nothing).
private extension SelfTestControllerTests {
    // MARK: - Bound to the armed trial

    @Test
    func `outside an armed trial the request is refused and nothing is tested or stopped`() async throws {
        let probes = FakeSelfTestProbes()
        let harness = try ControllerHarness(selfTestProbes: probes)
        try await harness.install()
        let generation = try await harness.start() // An ordinary connect, no trial.
        try await harness.ports.engine?.setPeers([peer(handshake: false)])
        for named in [nil, UUID()] {
            await #expect(throws: DaemonError.cutoverTrialChanged) {
                _ = try await harness.controller.runSelfTest(
                    connectionUID: Self.uid, deadlineSeconds: 10, onlyTrial: named, expectedGeneration: generation,
                )
            }
        }
        #expect(probes.calls.resolves.isEmpty)
        await assertStillUp(harness)
        #expect(harness.journal.snapshot().intent != nil)
    }

    @Test
    func `another trial's id and a confirmed or ended trial are refused like End Trial`() async throws {
        let rig = try await trial(handshake: true)
        await #expect(throws: DaemonError.cutoverTrialChanged) { _ = try await ask(rig, trial: .some(UUID())) }
        await #expect(throws: DaemonError.cutoverTrialChanged) { _ = try await ask(rig, trial: .some(nil)) }
        try await rig.harness.controller.confirmCutover(connectionUID: Self.uid)
        await #expect(throws: DaemonError.cutoverTrialChanged) { _ = try await ask(rig) } // Confirmed: no longer armed.
        #expect(rig.probes.calls.resolves.isEmpty)
        await assertStillUp(rig.harness)
    }

    @Test
    func `the tunnel's generation must be named and current`() async throws {
        let rig = try await trial(handshake: true)
        await #expect(throws: DaemonError.malformedMessage) { _ = try await ask(rig, generation: .some(nil)) }
        let wrong = Generation(rawValue: rig.generation.rawValue + 5)
        await #expect(throws: DaemonFailure.controllerStaleGeneration(expected: wrong, actual: rig.generation)) {
            _ = try await ask(rig, generation: .some(wrong))
        }
        #expect(rig.probes.calls.resolves.isEmpty)
        await assertStillUp(rig.harness)
    }

    @Test
    func `another user cannot test or roll back the trial`() async throws {
        let rig = try await trial(handshake: false)
        await #expect(throws: DaemonError.notAuthorised(.notOwner)) { _ = try await ask(rig, uid: Self.uid + 1) }
        #expect(rig.probes.calls.resolves.isEmpty)
        await assertStillUp(rig.harness)
    }

    @Test
    func `a second test while one runs is refused and the first is unharmed`() async throws {
        let rig = try await trial(handshake: false)
        let first = Task { try await ask(rig, seconds: 30) }
        _ = await rig.harness.clock.sleeps.first { $0 == .seconds(5) } // The first test is waiting to retry.
        await #expect(throws: DaemonFailure(code: .slotRefused)) { _ = try await ask(rig) }
        first.cancel()
        _ = try await first.value
    }

    @Test
    func `a trial confirmed while the test runs is not rolled back by a late failure`() async throws {
        let rig = try await trial(handshake: false)
        let task = Task { try await ask(rig, seconds: 10) }
        _ = await rig.harness.clock.sleeps.first { $0 == .seconds(5) } // The runner is waiting on its retry.
        try await rig.harness.controller.confirmCutover(connectionUID: Self.uid)
        let driver = Task { for await duration in
            rig.harness.clock.sleeps where duration == .seconds(5) { rig.harness.clock.advance(duration) }
        }
        rig.harness.clock.advance(.seconds(5))
        defer { driver.cancel() }
        let result = try await task.value
        #expect(!result.passed && !result.disconnected)
        #expect(await rig.harness.controller.status.cutover == .confirmed)
        await assertStillUp(rig.harness)
    }

    @Test
    func `a trial the user ended during the test is not ended again and the result says nothing was disconnected by it`() async throws {
        let rig = try await trial(handshake: false)
        let task = Task { try await ask(rig, seconds: 30) }
        _ = await rig.harness.clock.sleeps.first { $0 == .seconds(5) } // The runner is waiting on its retry.
        try await rig.harness.controller.stopCurrentIfNeeded(reason: .userRequested, uid: Self.uid) // Rolls the trial back.
        rig.harness.clock.advance(.seconds(5))
        let result = try await task.value
        #expect(result.handshake == .failed(.tunnelDown) && !result.disconnected)
        await assertRolledBack(rig.harness)
    }

    @Test
    func `a cancelled request ends nothing`() async throws {
        let rig = try await trial(handshake: false)
        let task = Task { try await ask(rig, seconds: 30) }
        _ = await rig.harness.clock.sleeps.first { $0 == .seconds(5) } // The runner is waiting on its retry.
        task.cancel()
        let result = try await task.value
        #expect(!result.passed && !result.disconnected)
        await assertStillUp(rig.harness)
        #expect(await rig.harness.controller.cutoverIsArmed)
    }

    @Test
    func `the request reaches the controller through its service entry with the envelope's trial and generation`() async throws {
        let rig = try await trial(handshake: true)
        let peer = VerifiedPeerIdentity(uid: Self.uid, pid: 7, auditSessionID: 10, codeSigningVerdict: .requirementSatisfied)
        let profiles: Set<UUID> = [rig.harness.profile.id]
        let unbound = await rig.harness.controller.handle(
            .runSelfTest(deadlineSeconds: 10),
            context: DaemonRequestContext(peer: peer, visibleProfileIDs: profiles, clientBuild: 1, expectedGeneration: rig.generation),
            secrets: nil,
        )
        #expect(unbound == .error(.cutoverTrialChanged))
        var context = DaemonRequestContext(peer: peer, visibleProfileIDs: profiles, clientBuild: 1, expectedGeneration: rig.generation)
        context.onlyCutoverTrial = rig.trial
        let reply = await rig.harness.controller.handle(.runSelfTest(deadlineSeconds: 10), context: context, secrets: nil)
        guard case let .selfTestResult(result) = reply else { Issue.record("unexpected reply \(reply)"); return }
        #expect(result.passed)
    }

    @Test(arguments: [(-5, 10), (0, 10), (9, 10), (120, 120), (301, 300), (Int.max, 300)])
    func `the daemon clamps the budget to ten through three hundred seconds`(_ asked: Int, _ used: Int) async throws {
        let rig = try await trial(handshake: false)
        #expect(try await test(rig, seconds: asked).elapsedSeconds == used)
    }
}

/// A reassert of the same tunnel, a failed counter read, and which DNS server and routes the plan takes.
private extension SelfTestControllerTests {
    // MARK: - The same tunnel through a reassert

    @Test
    func `a reassert in the middle of the test does not end it: a late handshake still passes and the tunnel stays up`() async throws {
        let rig = try await trial(handshake: false)
        let harness = rig.harness
        let task = Task { try await ask(rig, seconds: 60) }
        _ = await harness.clock.sleeps.first { $0 == .seconds(5) } // The runner is waiting on its retry. // Pass one found no handshake.
        try await harness.controller.powerChanged(.sleep)
        try await harness.controller.powerChanged(.wake)
        #expect(await harness.controller.status.phase == .reasserting(rig.generation, reason: .wake))
        harness.clock.advance(.seconds(5)) // Pass two runs while reasserting.
        _ = await harness.clock.sleeps.first { $0 == .seconds(5) } // The runner is waiting on its retry.
        #expect(await harness.controller.status.phase == .reasserting(rig.generation, reason: .wake))
        try await harness.ports.engine?.setPeers([peer(handshake: true)])
        harness.clock.advance(.seconds(5))
        let result = try await task.value
        #expect(result.passed && !result.disconnected)
        // Still the same tunnel: reasserting (no handshake event came), engine kept, intent kept, trial armed.
        #expect(await harness.controller.status.phase == .reasserting(rig.generation, reason: .wake))
        #expect(harness.journal.snapshot().intent != nil)
        #expect(await !harness.controller.engines.isEmpty)
        #expect(await harness.controller.cutoverIsArmed)
    }

    @Test
    func `a test asked of a tunnel that is already reasserting runs`() async throws {
        let rig = try await trial(handshake: true)
        try await rig.harness.controller.powerChanged(.sleep)
        try await rig.harness.controller.powerChanged(.wake)
        #expect(try await test(rig).passed)
        #expect(rig.harness.journal.snapshot().intent != nil)
        #expect(await rig.harness.controller.cutoverIsArmed)
    }

    @Test
    func `a failed counter read skips that pass and the test goes on`() async throws {
        let rig = try await trial(handshake: true)
        await rig.harness.ports.engine?.setStatisticsFailing(true)
        let task = Task { try await ask(rig, seconds: 60) }
        _ = await rig.harness.clock.sleeps.first { $0 == .seconds(5) } // Pass one could not read.
        await rig.harness.ports.engine?.setStatisticsFailing(false)
        let driver = Task { for await duration in
            rig.harness.clock.sleeps where duration == .seconds(5) { rig.harness.clock.advance(duration) }
        }
        defer { driver.cancel() }
        rig.harness.clock.advance(.seconds(5))
        let result = try await task.value
        #expect(result.passed && !result.disconnected)
        await assertStillUp(rig.harness)
    }

    // MARK: - Which DNS server, which routes

    @Test
    func `a DNS server outside the installed routes is not probed and its step is skipped`() async throws {
        let rig = try await trial(handshake: true) { profile in
            profile.interface.dns = try [DNSServer("192.168.1.1")] // A LAN resolver, outside the tunnel's AllowedIPs.
            profile.peers[0].allowedIPs = try [IPAddressRange("10.0.0.0/8")]
        }
        let result = try await test(rig)
        #expect(rig.probes.calls.resolves.isEmpty && rig.probes.calls.connects.isEmpty)
        #expect(result.dns == .notApplicable(.noDNS) && result.traffic == .notApplicable(.noDNS))
        #expect(!rig.probes.calls.datagrams.isEmpty)
    }

    @Test
    func `ranges the exclusions joined into one route still count as the tunnel's`() async throws {
        let rig = try await trial(handshake: true) { profile in
            profile.protection.dnsPolicy = .systemDefault
            profile.peers[0].allowedIPs = try [IPAddressRange("192.168.0.0/24"), IPAddressRange("192.168.1.0/24")]
            profile.exclusions.ranges = try [IPAddressRange("198.51.100.0/24")]
        }
        _ = try await test(rig)
        // Without a route of the tunnel there would be nothing to send a datagram to.
        #expect(Set(rig.probes.calls.datagrams.map(\.address)) == ["192.168.0.1"])
    }

    @Test
    func `the first DNS server the tunnel can reach is the one probed, not the first listed`() async throws {
        let rig = try await trial(handshake: true) { profile in
            profile.interface.dns = try [DNSServer("2001:db8::53"), DNSServer("192.168.1.1"), DNSServer("10.77.0.1")]
            profile.peers[0].allowedIPs = try [IPAddressRange("10.0.0.0/8")]
        }
        _ = try await test(rig) // The IPv6 server is routed into the tunnel (black-holed) but no peer accepts it.
        #expect(rig.probes.calls.resolves.map(\.server) == ["10.77.0.1"])
    }

    @Test
    func `with the system DNS policy the tunnel's servers are never probed`() async throws {
        let rig = try await trial(handshake: true) { $0.protection.dnsPolicy = .systemDefault }
        let result = try await test(rig)
        #expect(rig.probes.calls.resolves.isEmpty && result.dns == .notApplicable(.noDNS))
    }

    @Test
    func `a DNS answer without an address fails a full tunnel unless its DNS serves some domains only`() async throws {
        for (policy, traffic) in [
            (DNSPolicy.tunnelAll, SelfTestStepOutcome.failed(.noTraffic)),
            (.split(["office.example.test"]), .notApplicable(.noUsableAddress)),
        ] {
            let probes = FakeSelfTestProbes()
            probes.onResolve = { _ in .addresses([]) }
            let rig = try await trial(handshake: true, probes: probes) { $0.protection.dnsPolicy = policy }
            let result = try await test(rig)
            #expect(result.dns == .passed && result.traffic == traffic)
            #expect(probes.calls.heads.isEmpty)
        }
    }

    @Test
    func `a user exclusion carves its range out of the routes, so a HEAD to it is not attempted`() async throws {
        let probes = FakeSelfTestProbes()
        probes.onResolve = { _ in .addresses(["17.253.144.10"]) }
        let rig = try await trial(handshake: true, probes: probes) { profile in
            profile.exclusions.ranges = try [IPAddressRange("17.0.0.0/8")]
        }
        let result = try await test(rig)
        #expect(result.traffic == .notApplicable(.splitTunnel))
        #expect(probes.calls.heads.isEmpty)
        #expect(Set(probes.calls.connects.map(\.address)) == ["10.77.0.1"])
    }
}

/// A full tunnel with no DNS of its own, a hung engine, and the confirm a reassert refuses.
private extension SelfTestControllerTests {
    // MARK: - Full tunnel evidence

    @Test
    func `a full tunnel on the system DNS policy resolves with the daemon's resolver and passes on the HEAD through the tunnel`(
    ) async throws {
        let rig = try await trial(handshake: true) { $0.protection.dnsPolicy = .systemDefault }
        await rig.harness.ports.setAnswers(["17.253.144.77"]) // The daemon's own lookup, outside the tunnel.
        let before = rig.harness.ports.dns.physicalLookups.count
        let result = try await test(rig)
        #expect(result.passed && result.traffic == .passed && result.dns == .notApplicable(.noDNS))
        // Flat counters in this fake: only the HEAD, through the tunnel interface, can have passed it.
        #expect(rig.probes.calls.heads.map(\.address) == ["17.253.144.77"])
        #expect(rig.probes.calls.resolves.isEmpty && rig.probes.calls.datagrams.isEmpty)
        #expect(Array(rig.harness.ports.dns.physicalLookups.dropFirst(before)) == rig.probes.calls.heads.map(\.host))
        await assertStillUp(rig.harness)
    }

    @Test
    func `a full tunnel whose HEAD fails is rolled back even though a keepalive could have grown the counters`() async throws {
        let probes = FakeSelfTestProbes()
        probes.onHead = { _ in .timedOut }
        let rig = try await trial(handshake: true, probes: probes) { $0.protection.dnsPolicy = .systemDefault }
        await rig.harness.ports.setAnswers(["17.253.144.77"])
        let result = try await test(rig)
        #expect(!result.passed && result.traffic == .failed(.timedOut) && result.disconnected)
        await assertRolledBack(rig.harness)
    }

    @Test
    func `a split tunnel without DNS still rests on the documented fallback and never uses the daemon's resolver`() async throws {
        let rig = try await trial(handshake: true) { profile in
            profile.interface.dns = try [DNSServer("192.168.1.1")]
            profile.peers[0].allowedIPs = try [IPAddressRange("10.0.0.0/8")]
        }
        await rig.harness.ports.setAnswers(["17.253.144.77"])
        let before = rig.harness.ports.dns.physicalLookups.count
        let result = try await test(rig)
        #expect(rig.harness.ports.dns.physicalLookups.count == before, "a split tunnel asked the resolver outside the tunnel")
        #expect(rig.probes.calls.heads.isEmpty && result.traffic == .notApplicable(.noDNS))
        #expect(!rig.probes.calls.datagrams.isEmpty)
    }

    // MARK: - A hung engine

    @Test
    func `a hung statistics read is abandoned after its limit, so the test goes on and the next one is not refused`() async throws {
        let rig = try await trial(handshake: true)
        let gate = BlockingGate()
        defer { gate.open() }
        await rig.harness.ports.engine?.hangStatistics(gate)
        let task = Task { try await ask(rig, seconds: 60) }
        try await waitForCondition { gate.waiters > 0 }
        _ = await rig.harness.clock.sleeps.first { $0 == .seconds(3) } // The read's own limit, on the controller's clock.
        rig.harness.clock.advance(.seconds(3))
        _ = await rig.harness.clock.sleeps.first { $0 == .seconds(5) } // The unreadable pass is skipped; the runner retries.
        gate.open()
        let driver = Task { for await duration in
            rig.harness.clock.sleeps where duration == .seconds(5) { rig.harness.clock.advance(duration) }
        }
        defer { driver.cancel() }
        rig.harness.clock.advance(.seconds(5))
        let result = try await task.value
        #expect(result.passed && !result.disconnected)
        // The flag is clear: a later test is answered, not refused as busy.
        #expect(try await test(rig).passed)
    }

    // MARK: - The confirm a reassert refuses

    @Test
    func `while the tunnel is reasserting the confirm is refused as busy on the wire, and goes through once it is active`() async throws {
        let rig = try await trial(handshake: true)
        let harness = rig.harness
        try await harness.controller.powerChanged(.sleep)
        try await harness.controller.powerChanged(.wake)
        #expect(await harness.controller.status.phase == .reasserting(rig.generation, reason: .wake))
        await #expect(throws: DaemonFailure(code: .slotRefused)) { try await harness.controller.confirmCutover(connectionUID: Self.uid) }
        let peer = VerifiedPeerIdentity(uid: Self.uid, pid: 7, auditSessionID: 10, codeSigningVerdict: .requirementSatisfied)
        let context = DaemonRequestContext(
            peer: peer, visibleProfileIDs: [harness.profile.id], clientBuild: 1, expectedGeneration: nil,
        )
        // The client retries exactly this reply (`DaemonError.busy`) while the trial is armed.
        #expect(await harness.controller.handle(.confirmCutover, context: context, secrets: nil) == .error(.busy))
        #expect(await harness.controller.cutoverIsArmed)
        await harness.handshake(rig.generation)
        #expect(await harness.controller.status.phase == .active(rig.generation))
        #expect(await harness.controller.handle(.confirmCutover, context: context, secrets: nil) == .ok)
        #expect(await harness.controller.status.cutover == .confirmed)
        await assertStillUp(harness)
    }
}
