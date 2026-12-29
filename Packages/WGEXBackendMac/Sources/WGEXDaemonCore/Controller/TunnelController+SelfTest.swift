// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXEngineInterface

public extension TunnelController {
    /// The first-connect self-test of the tunnel of the armed cutover trial `onlyTrial`, started as `expectedGeneration`
    /// (docs/design/migration.md section 4). Trial-only: refused with `cutoverTrialChanged` unless that trial is the armed one
    /// (checked again before anything is ended), and with a stale-generation error unless that tunnel is the current one, so a
    /// retried or late request never tests or stops anything else. It runs handshake, DNS and the real-traffic step for up to
    /// `deadlineSeconds` (clamped to 10...300) on the continuous clock, the clock the client's own wait runs on, holding no
    /// admission and no lock while it waits. A failed test ends the trial only through `abortCutover` (the rollback that removes
    /// the trial's own blocks, routes and DNS); a passed test changes nothing and the app then confirms the trial. The result
    /// says whether the trial was rolled back (`disconnected`). Nothing connected to test throws `controllerNotActive`, and a
    /// second test while one runs is refused.
    func runSelfTest(
        connectionUID: UInt32, deadlineSeconds: Int, onlyTrial: UUID?, expectedGeneration: Generation?,
    ) async throws -> SelfTestResult {
        guard let onlyTrial, let trial = journal.snapshot().cutover, trial.id == onlyTrial, cutoverIsArmed else {
            throw DaemonError.cutoverTrialChanged
        }
        guard connectionUID == 0 || connectionUID == trial.ownerUID else { throw DaemonError.notAuthorised(.notOwner) }
        guard let expectedGeneration else { throw DaemonError.malformedMessage }
        try checkExpected(expectedGeneration)
        guard !cutover.selfTestRunning else { throw DaemonFailure(code: .slotRefused) }
        guard let target = selfTestTarget(trial: trial) else { throw DaemonFailure.controllerNotActive }
        cutover.selfTestRunning = true
        defer { cutover.selfTestRunning = false }
        var plan = target.plan
        plan.budget = .seconds(min(max(deadlineSeconds, 10), 300))
        let runner = SelfTestRunner(
            plan: plan, tunnel: ControllerSelfTestReader(controller: self, generation: target.generation),
            probes: ports.selfTest, clock: clock,
            outsideResolver: { [weak self] host in await self?.selfTestLookup(host) ?? [] },
        )
        var result = await runner.run()
        guard !result.passed else { return result }
        // Only the trial and tunnel that were tested: one confirmed, ended or replaced meanwhile is left alone.
        guard !Task.isCancelled, generation == target.generation, intended?.profileID == target.profileID,
              journal.snapshot().cutover?.id == trial.id, cutoverIsArmed else { return result }
        operationLog("self-test failed; rolling the trial back")
        do {
            try await abortCutover(connectionUID: connectionUID, via: .runSelfTest, onlyTrial: trial.id)
            result.disconnected = true
        } catch {
            // The failure stands as the answer; what the rollback left is for the status the app reads next.
            operationLog("self-test: the rollback failed")
        }
        return result
    }

    /// The daemon's own lookup, outside the tunnel, for a full tunnel with no DNS server of its own to ask (only the lookup
    /// leaves the tunnel; the HEAD that follows goes through it).
    internal func selfTestLookup(_ host: String) async -> [String] {
        let found = await (try? ports.resolver.resolve(host: host, underlay: underlay)) ?? []
        return UnderlayResolver.validLiterals(found)
    }

    internal func selfTestReading(generation epoch: Generation) async -> SelfTestReading {
        guard epoch == generation, !needsRecovery, let engine = engines[epoch] else { return .gone }
        // A reassert (endpoint rotation, path change, wake) or a captive window of the same generation is the same tunnel.
        guard Self.testedGeneration(of: snapshot.phase) == epoch else { return .gone }
        let statistics = await boundedStatistics(of: engine)
        // The tunnel may have ended while the engine answered.
        guard epoch == generation, engines[epoch] != nil else { return .gone }
        guard let statistics else { return .unreadable }
        return .reading(SelfTestSample(
            lastHandshake: statistics.peers.compactMap(\.lastHandshake).max(),
            rxBytes: statistics.peers.reduce(0) { $0 &+ $1.rxBytes },
        ))
    }
}

private extension TunnelController {
    /// How long one counter read may take. A hung engine must not hold the test (and its single-flight flag) forever; the read
    /// then counts as unreadable and the runner's budget decides.
    static let statisticsLimit = Duration.seconds(3)

    /// One counter read, abandoned (not awaited) after `statisticsLimit` on the controller's clock, or when the request is
    /// cancelled.
    func boundedStatistics(of engine: any EngineControlling) async -> TunnelStatistics? {
        let clock = clock
        return await raceAgainstLimit(
            Self.statisticsLimit, sleep: { try await clock.sleep(for: $0) }, otherwise: TunnelStatistics?.none,
        ) { try? await engine.statistics() }
    }

    /// The generation of a phase the tunnel is up in: active, or reasserting or in a captive window (the same tunnel; the
    /// engine and the utun stay).
    static func testedGeneration(of phase: TunnelPhase) -> Generation? {
        switch phase {
        case let .active(generation), let .reasserting(generation, _), let .captiveWindow(generation, _): generation
        default: nil
        }
    }

    struct SelfTestTarget {
        let generation: Generation
        let profileID: UUID
        let plan: SelfTestPlan
    }

    /// The trial's tunnel with its probe plan; nil unless it is active on this launch's engine.
    func selfTestTarget(trial: CutoverRecord) -> SelfTestTarget? {
        guard let intended, intended.profileID == trial.profileID, !needsRecovery,
              let active = Self.testedGeneration(of: snapshot.phase), active == generation,
              engines[active] != nil, let identity = resource(active).identity,
              let profile = policyProfile, profile.id == intended.profileID else { return nil }
        let routes = installedTunnelRanges(active, interfaceName: identity.name, allowedIPs: profile.peers.flatMap(\.allowedIPs))
        var plan = SelfTestPlan(
            interfaceIndex: identity.interfaceIndex, dnsServer: selfTestDNSServer(profile, routes: routes), routes: routes,
        )
        // Peers that route all IPv4, as one default or in parts (0.0.0.0/1 and 128.0.0.0/1), and a tunnel that installed IPv4
        // routes: a full tunnel, whose test must pass a real HEAD.
        let allowedIPv4 = profile.peers.flatMap(\.allowedIPs).filter { !$0.isIPv6 }
        plan.fullTunnel = routes.contains { !$0.isIPv6 } && IPAddressRange.merged(allowedIPv4).contains(.allIPv4)
        if case .split = profile.protection.dnsPolicy { plan.splitDNS = true }
        plan.ownAddresses = profile.interface.addresses
        return SelfTestTarget(generation: active, profileID: intended.profileID, plan: plan)
    }

    /// The ranges a probe bound to the utun can really get an answer from: the installed routes (user exclusions carved out,
    /// a default as its two halves), without the underlay canary and its scoped halves, and only those the peers' AllowedIPs
    /// cover, joined as the exclusions join them (an IPv6 default is routed into the tunnel to black-hole it, and the engine
    /// drops what no peer accepts).
    func installedTunnelRanges(_ generation: Generation, interfaceName: String, allowedIPs: [IPAddressRange]) -> [IPAddressRange] {
        let resources = resource(generation)
        let canary = Set(resources.canaryRoute?.routes ?? [])
        let accepted = IPAddressRange.merged(allowedIPs)
        return resources.routes
            .filter { !canary.contains($0) && $0.interfaceName == interfaceName }
            .compactMap { try? IPAddressRange("\($0.destination)/\($0.prefixLength)") }
            .filter { range in accepted.contains { $0.contains(range) } }
    }

    /// The first DNS server a probe bound to the utun can reach, when the profile's DNS policy uses its servers at all. A
    /// server outside the installed routes (a LAN resolver allowed out on the underlay, or an excluded range) is answered
    /// outside the tunnel, so it says nothing about it; when in doubt the step is skipped rather than failed.
    func selfTestDNSServer(_ profile: TunnelProfile, routes: [IPAddressRange]) -> String? {
        guard profile.protection.dnsPolicy != .systemDefault else { return nil }
        return profile.interface.dns.map(\.stringRepresentation).first { server in
            guard let literal = try? IPAddressRange(server) else { return false }
            return routes.contains { $0.contains(literal) }
        }
    }
}

private struct ControllerSelfTestReader: SelfTestTunnelReading {
    let controller: TunnelController
    let generation: Generation
    func sample() async -> SelfTestReading {
        await controller.selfTestReading(generation: generation)
    }
}
