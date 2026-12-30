// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

// MARK: Lifecycle

/// The IPv6 NAT record flows through the IPv4 lifecycle (M08-T19, T19b, T19c): journalled before the load that installs
/// it, killed after the load that changes the nat section, kept until the disconnect has proven the empty anchor.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATIPv6LifecycleTests {
    typealias F = PortNAT6Fixture
    typealias L = PortNATFixture

    @Test
    func `the IPv6 source and interface are journalled before every nat load that installs them`() async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        let enforcer = try await F.enforcer(system, journal: journal)
        await system.probeJournal { journal.readState() }
        try await enforcer.apply(L.connected)
        let loaded = await system.loaded
        #expect(loaded.contains("nat on en1 inet6 proto udp from fd77::2 port 1911 to any tag WGEX_PX -> 2001:db8:1::5 static-port"))
        #expect(loaded.contains("route-to (en1 fe80::1) inet6"))
        #expect(await enforcer.verification() == .protected)
        #expect(journal.readState().natSources == [L.source, F.source6])
        #expect(journal.readState().natInterfaces == ["en0", "en1"])
        let probes = await system.journalAtNATLoads
        #expect(probes.contains { $0.commit }, "the translation was committed")
        #expect(probes.allSatisfy { $0.sources == [L.source, F.source6] && $0.interfaces == ["en0", "en1"] })
        #expect(await system.violations == [])
    }

    enum Transition: String, CaseIterable, Sendable {
        case addressChange, routerLoss, interfaceChange, portRemoval, captiveWindow, disconnect
    }

    /// The load that changes the nat section commits first, then `-k A6` runs, and no state names A6 afterwards.
    @Test(arguments: Transition.allCases)
    func `every transition kills the IPv6 source states after the load that changed the nat section`(
        transition: Transition,
    ) async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        let enforcer = try await F.enforcer(system, journal: journal)
        try await enforcer.apply(L.connected)
        await system.seedState(F.natState6)
        let start = await system.calls.count
        switch transition {
        case .addressChange:
            try await enforcer.setModifiers(F.modifiers(underlay: F.underlay(target6: "2001:db8:1::6")))
            try await enforcer.apply(L.connected)
        case .routerLoss:
            try await enforcer.setModifiers(F.modifiers(underlay: F.underlay(router6: nil)))
            try await enforcer.apply(L.connected)
        case .interfaceChange:
            try await enforcer.setModifiers(F.modifiers(underlay: F.underlay(ipv6Name: "en2")))
            try await enforcer.apply(L.connected)
        case .portRemoval:
            try await enforcer.setModifiers(F.modifiers(["6881-6889/udp"]))
            try await enforcer.apply(L.connected)
        case .captiveWindow:
            try await enforcer.apply(.captiveWindow(expires: Date().addingTimeInterval(300)))
        case .disconnect:
            try await enforcer.apply(.disconnected)
        }
        let calls = await Array(system.calls[start...]), anchors = await Array(system.anchorAfter[start...])
        let load = try #require(calls.firstIndex(of: L.commit))
        let kill = try #require(calls.firstIndex(of: ["-k", F.source6]))
        #expect(load < kill)
        #expect(await !F.namesSource6(system.stateLines))
        #expect(await system.violations == [])
        await Self.expectOutcome(transition, anchor: anchors[load], enforcer: enforcer, system: system, journal: journal)
    }

    /// What each transition leaves: the new nat section and the record.
    static func expectOutcome(
        _ transition: Transition, anchor: String, enforcer: PolicyEnforcer, system: PFNATSystem, journal: PFMemoryJournal,
    ) async {
        let state = journal.readState()
        switch transition {
        case .addressChange:
            #expect(anchor.contains("-> 2001:db8:1::6 static-port") && !anchor.contains("2001:db8:1::5"))
            #expect(state.natSources == [L.source, F.source6])
            #expect(await enforcer.verification() == .protected)
        case .routerLoss:
            #expect(!anchor.contains("nat on en1"))
            #expect(anchor.contains("nat on en0 inet proto") && !anchor.contains("route-to (en1"))
            #expect(state.natSources == [L.source], "IPv6 listed ports stay in the tunnel")
        case .interfaceChange:
            #expect(anchor.contains("nat on en2 inet6") && !anchor.contains("nat on en1"))
            #expect(state.natInterfaces?.contains("en2") == true)
        case .portRemoval:
            #expect(!anchor.contains("port 1911"))
            #expect(anchor.contains("nat on en1 inet6 proto udp from fd77::2 port 6881:6889"))
        case .captiveWindow: #expect(!anchor.contains("nat on") && !anchor.contains("route-to"))
        case .disconnect:
            #expect(await system.loaded.isEmpty)
            #expect(state.natSources == nil && state.emptyPending == nil && state.natInterfaces == nil)
        }
    }

    /// A router-only change re-renders block A's IPv6 route-to target; the nat section, which does not name it, stays.
    @Test
    func `an IPv6 router-only change reloads the route-to target`() async throws {
        let system = PFNATSystem()
        let enforcer = try await F.enforcer(system)
        try await enforcer.apply(L.connected)
        let first = await system.loaded
        let before = PFNATSystem.sections(first).nat
        try await enforcer.setModifiers(F.modifiers(underlay: F.underlay(router6: "fe80::2")))
        try await enforcer.apply(L.connected)
        let loaded = await system.loaded
        #expect(loaded.contains("route-to (en1 fe80::2) inet6") && !loaded.contains("route-to (en1 fe80::1)"))
        #expect(PFNATSystem.sections(loaded).nat == before)
        #expect(await enforcer.verification() == .protected)
        #expect(await system.violations == [])
    }

    /// DEC-165: the stop's `.disconnecting` loads the blocking text and kills A6's states after it; the record keeps A6
    /// until the disconnect has committed the empty text, read `-sn` back and released the reference. A failed release
    /// keeps the record and the blocking text under a held reference; the retry finishes it.
    @Test
    func `a disconnect cleans the IPv6 record only after the empty anchor and the release`() async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        let enforcer = try await F.enforcer(system, journal: journal)
        try await enforcer.apply(L.connected)
        await system.seedState(F.natState6)
        let start = await system.calls.count
        try await enforcer.apply(.disconnecting)
        var calls = await Array(system.calls[start...])
        var anchors = await Array(system.anchorAfter[start...])
        let blocking = try #require(calls.firstIndex(of: L.commit))
        #expect(L.isBlocking(anchors[blocking]))
        let kill = try #require(calls.firstIndex(of: ["-k", F.source6]))
        #expect(blocking < kill)
        #expect(await !F.namesSource6(system.stateLines))
        #expect(journal.readState().natSources?.contains(F.source6) == true, "kept until the disconnect is proven")
        await system.failRelease()
        await #expect(throws: DaemonFailure.self) { try await enforcer.apply(.disconnected) }
        let blockingText = await system.loaded, held = await system.referenceHeld
        #expect(L.isBlocking(blockingText) && held)
        #expect(journal.readState().natSources?.contains(F.source6) == true && journal.readState().emptyPending == true)
        await system.heal()
        let retry = await system.calls.count
        try await enforcer.apply(.disconnected)
        calls = await Array(system.calls[retry...]); anchors = await Array(system.anchorAfter[retry...])
        let empty = try #require(anchors.firstIndex(of: ""))
        let natRead = try #require(calls.lastIndex(of: ["-a", "com.apple/wgex", "-sn"]))
        let release = try #require(calls.firstIndex { $0.first == "-X" })
        #expect(empty < natRead && natRead < release)
        #expect(await system.loaded.isEmpty)
        #expect(await enforcer.verification() == .unprotected)
        let state = journal.readState()
        #expect(state.token == nil && state.natSources == nil && state.natInterfaces == nil && state.emptyPending == nil)
        #expect(await system.violations == [])
    }

    /// A restart whose journal names A6 on en1 while the new primary has no IPv6: `-k` keeps failing, so the recovery
    /// flushes the journalled en1 and reads the states clean. The record stays until the disconnect.
    @Test
    func `a restart cleans the journalled IPv6 source on its journalled interface`() async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal(token: "99")
        try journal.writeNATRecovery(sources: [F.source6], interfaces: ["en1"], emptyPending: false)
        await system.seedState(F.natState6)
        let restarted = try await F.enforcer(system, journal: journal, underlay: PortNATFixture.underlay())
        await system.failKills(.max)
        // Every kill fails, the by-source kill of the physical addresses too, so this load is reported failed.
        try? await restarted.apply(.error)
        let calls = await system.calls
        #expect(calls.contains(["-i", "en1", "-F", "states"]))
        #expect(await !F.namesSource6(system.stateLines))
        #expect(journal.readState().natSources == [F.source6] && journal.readState().natInterfaces == ["en1"])
        #expect(await system.violations == [])
        await system.heal()
        try await restarted.apply(.disconnected)
        #expect(journal.readState().natSources == nil && journal.readState().natInterfaces == nil)
    }

    /// M08-T19c: a lockdown stop keeps the record past its blocking load until the teardown has finished.
    @Test
    func `a lockdown load keeps the IPv6 record until the teardown finishes`() async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        let enforcer = try await F.enforcer(system, journal: journal)
        try await enforcer.apply(L.connected)
        await system.seedState(F.natState6)
        try await enforcer.apply(.lockdown)
        #expect(await !F.namesSource6(system.stateLines))
        #expect(journal.readState().natSources == [L.source, F.source6], "kept for the teardown")
        try await enforcer.finishTeardown()
        #expect(journal.readState().natSources == nil)
        #expect(await enforcer.verification() == .blocked)
        #expect(await system.violations == [])
    }

    /// R1 blocker 2: the IPv4-only tunnel under blockOutside routes IPv6 over the placeholder, which is never translated
    /// or journalled, even with the seam on: its listed IPv6 traffic stays in the tunnel.
    @Test
    func `the placeholder source is never translated or journalled`() async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        let enforcer = try await F.enforcer(system, journal: journal, profile: F.profile(ipv6Address: false))
        try await enforcer.apply(L.connected)
        let loaded = await system.loaded
        #expect(!loaded.contains(F.placeholder) && !loaded.contains("nat on en1 inet6") && !loaded.contains("route-to (en1"))
        #expect(loaded.contains("nat on en0 inet proto tcp from 10.77.0.2 port 1911"))
        #expect(journal.readState().natSources == [L.source])
        #expect(await !enforcer.ipv6PortTranslationHeld(), "nothing to hold back without an IPv6 address")
    }

    /// Without an IPv6 router the IPv4 translation is exactly the M08-T18 one.
    @Test
    func `without an IPv6 router the loaded text is the IPv4 one`() async throws {
        let system = PFNATSystem(), reference = PFNATSystem()
        let enforcer = try await F.enforcer(system, underlay: F.underlay(router6: nil))
        try await enforcer.apply(L.connected)
        let ipv4 = try await F.enforcer(reference, underlay: F.underlay(router6: nil, target6: nil))
        try await ipv4.apply(L.connected)
        #expect(await system.loaded == reference.loaded)
        #expect(await !system.loaded.contains("inet6 proto tcp from fd77::2"))
        #expect(await system.loaded.contains("nat on en0 inet proto"))
    }

    @Test
    func `a missing nat-anchor drops the IPv6 translation too and reports it`() async throws {
        let system = PFNATSystem()
        await system.removeNATAnchor()
        let enforcer = try await F.enforcer(system, underlay: F.underlay(.ipv6Only))
        try await enforcer.apply(L.connected)
        let loaded = await system.loaded
        #expect(!loaded.contains("nat on") && !loaded.contains("route-to") && !loaded.contains("tagged"))
        #expect(await enforcer.portTranslationUnavailable())
        #expect(await enforcer.verification() == .protected)
    }
}

// MARK: Controller

@Suite(.timeLimit(.minutes(1)))
private struct PortNATIPv6ControllerTests {
    typealias F = PortNAT6Fixture
    typealias L = PortNATFixture
    typealias S = PortNATStopTests
    typealias T = PortNATDisconnectTableTests

    /// An IPv6 router or NAT address change is a translation-only change: with listed ports it re-applies the policy
    /// (the nat section and route-to follow it); with no exclusions it is recorded and deduplicated: no PF, route or DNS
    /// check runs, as on main, where the monitor dropped the unchanged snapshot (M08-T19d).
    @Test(arguments: [false, true])
    func `an IPv6 router or address change re-applies the policy only with listed ports`(ports: Bool) async throws {
        let harness = try ControllerHarness(); try await harness.install()
        if ports {
            var profile = harness.profile
            profile.exclusions.ports = try [PortExclusion("1911")]
            _ = try await harness.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        }
        _ = try await harness.start()
        let base = ControllerHarness.underlay
        func snapshot(router: String, address: String) -> UnderlaySnapshot {
            UnderlaySnapshot(
                v4: base.v4, v6: base.v6, resolvers: base.resolvers, interfaceNames: base.interfaceNames,
                ipv6Router: router, ipv6NATAddress: address,
            )
        }
        func change(to next: UnderlaySnapshot) async throws -> [String] {
            let offset = harness.trace.calls.count
            try await harness.controller.networkChanged(trigger: .configuration, underlay: UnderlayEvent(snapshot: next, satisfied: true))
            return Array(harness.trace.calls.dropFirst(offset))
        }
        _ = try await change(to: snapshot(router: "fe80::1", address: F.target6))
        let same = try await change(to: snapshot(router: "fe80::1", address: F.target6))
        #expect(!same.contains("pf.endpoints"))
        for next in [snapshot(router: "fe80::2", address: F.target6), snapshot(router: "fe80::2", address: "2001:db8:1::6")] {
            let changed = try await change(to: next)
            if ports {
                #expect(changed.contains("pf.endpoints"))
            } else {
                #expect(changed.isEmpty, "deduplicated: no PF, route or DNS check runs (\(changed))")
                #expect(await harness.controller.underlay == next, "the change is recorded")
            }
        }
    }

    /// The real enforcer under the controller with a dual-stack tunnel on a split underlay (`underlay`); `ipv6Translation`
    /// is the DEC-189 seam, off in production, and nil leaves the initialiser's production default in place (M08-T19d).
    static func rig(ipv6Translation: Bool? = true, underlay: UnderlaySnapshot = F.underlay()) async throws -> S.Rig {
        let system = PFNATSystem()
        let harness = try ControllerHarness(
            policyFactory: { journal in
                let runner = PFCtl(system: system), tokens = DaemonPFTokenJournal(journal: journal)
                let context = try PFContext(underlay: PFInterface("en0"), consoleUID: 501)
                let probe: @Sendable () async throws -> Void = { await system.probe() }
                guard let ipv6Translation else {
                    return try PolicyEnforcer(runner: runner, journal: tokens, context: context, canaryProbe: probe)
                }
                return try PolicyEnforcer(
                    runner: runner, journal: tokens, context: context, canaryProbe: probe, ipv6PortTranslation: ipv6Translation,
                )
            },
            underlay: underlay,
            portsTransform: { ports in
                DaemonPorts(
                    engineFactory: ports.engineFactory, routes: ports.routes, dns: ports.dns, policy: ports.policy,
                    resolver: ports.resolver, device: ports.device, verifier: S.EngineVerifier(), reality: ports.reality,
                    selfTest: UnavailableSelfTestProbes(),
                )
            },
        )
        await harness.ports.setInterfaceName("utun4")
        try await harness.install()
        let template = try F.profile(ports: ["6881-6889/udp", "1911"])
        var profile = harness.profile
        profile.interface = template.interface; profile.exclusions = template.exclusions; profile.peers = template.peers
        _ = try await harness.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        _ = try await harness.start()
        guard ipv6Translation == true else { return S.Rig(system: system, harness: harness) }
        #expect(await system.loaded.contains("nat on en1 inet6"), "IPv6 listed ports translate")
        #expect(harness.journal.snapshot().pfNATSources == [L.source, F.source6])
        await system.seedState(F.natState6)
        return S.Rig(system: system, harness: harness)
    }

    /// DEC-192 note (M08-T19d): macOS may publish the IPv6 addresses without their flags, so there is no NAT66 target. The
    /// listed ports' IPv6 traffic stays in the tunnel all the same, and the connected status names them.
    @Test
    func `the status names the held-back IPv6 ports when macOS omits the address flags`() async throws {
        let rig = try await Self.rig(ipv6Translation: nil, underlay: F.underlay(target6: nil))
        let status = await rig.harness.controller.status
        guard case .active = status.phase else { Issue.record("\(status.phase)"); return }
        #expect(status.unsupportedIPv6ExclusionPorts.sorted() == ["1911", "6881-6889/udp"])
        #expect(await S.stop(rig))
    }

    /// R1 blocker 1 (DEC-189): in production the IPv6 translation is inert; the connected status names the listed
    /// ports whose IPv6 traffic stays in the tunnel, the IPv4 ones still translate, and nothing IPv6 is journalled.
    @Test
    func `the status says IPv6 port exclusion is not supported yet while IPv4 translates`() async throws {
        let rig = try await Self.rig(ipv6Translation: nil)
        let loaded = await rig.system.loaded
        #expect(loaded.contains("nat on en0 inet proto udp from 10.77.0.2 port 1911") && !loaded.contains("inet6 proto udp from fd77::2"))
        #expect(rig.harness.journal.snapshot().pfNATSources == [L.source])
        let status = await rig.harness.controller.status
        guard case .active = status.phase else { Issue.record("\(status.phase)"); return }
        #expect(status.protection == .protected)
        #expect(status.unsupportedIPv6ExclusionPorts.sorted() == ["1911", "6881-6889/udp"])
        #expect(status.unsupportedExclusionPorts.isEmpty)
        #expect(await S.stop(rig))
        #expect(await rig.harness.controller.status.unsupportedIPv6ExclusionPorts.isEmpty, "idle clears it")
    }

    @Test
    func `a stop kills the IPv6 states and drops the record only with the empty anchor`() async throws {
        let rig = try await Self.rig()
        #expect(await S.stop(rig))
        let calls = await rig.system.calls
        let kill = try #require(calls.firstIndex(of: ["-k", F.source6]))
        let release = try #require(calls.lastIndex { $0.first == "-X" })
        #expect(kill < release)
        #expect(await rig.system.loaded.isEmpty)
        #expect(await rig.system.violations == [])
        #expect(await !F.namesSource6(rig.system.stateLines))
        let journal = rig.harness.journal.snapshot(), status = await rig.harness.controller.status
        #expect(journal.pfNATSources == nil && journal.pfNATInterfaces == nil && journal.pfEmptyPending == nil)
        #expect(status.phase == .idle && status.protection == .unprotected)
    }

    /// M08-T19c finding 4 for IPv6: a lockdown stop whose DNS removal fails keeps A6 journalled until the retry.
    @Test
    func `a lockdown stop whose DNS removal fails keeps the IPv6 record until the retry removes DNS`() async throws {
        let rig = try await Self.rig()
        let controller = rig.harness.controller
        var settings = MacGlobalSettings.defaults; settings.lockdown = true
        try await controller.setGlobalSettings(settings, connectionUID: ControllerHarness.uid)
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig))
        let loaded = await rig.system.loaded, held = await rig.system.referenceHeld
        #expect(!loaded.isEmpty && !loaded.contains("nat on") && held, "lockdown under the reference")
        #expect(rig.harness.journal.snapshot().pfNATSources == [L.source, F.source6], "A6 stays journalled while DNS is pending")
        #expect(await !F.namesSource6(rig.system.stateLines))
        await T.heal(rig)
        await T.tick(rig, controller)
        let journal = rig.harness.journal.snapshot()
        #expect(journal.pfNATSources == nil && journal.pfEmptyPending == nil, "the finished teardown drops the record")
        let status = await controller.status
        #expect(status.phase == .idle && status.protection == .blocked, "\(status.phase) \(status.protection)")
    }
}
