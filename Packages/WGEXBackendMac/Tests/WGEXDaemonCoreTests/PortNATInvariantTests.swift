// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M08-T18 R3, R4: the fail-closed invariant. The fake checks after every pfctl command that the anchor changes only by
/// an atomic commit of a whole text, so it holds (a) a complete rendered ruleset, (b) the blocking ruleset or (c) the last
/// committed text untouched, and is never emptied straight from translation. Each failure point is walked from a
/// protected connected load on every path that loads the blocking text: a connected apply's recovery, token acquisition,
/// liveness repair and a disconnect. Protected is reported only in (a); the verifier gets the blocking text, and so may
/// report blocked, only once the NAT state clean-up has been verified.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATInvariantTests {
    enum Point: String, CaseIterable, Sendable {
        case natCommit, natReadBack, blockingLoadOnce, blockingLoad, blockingReadBack
        case kill, interfaceFlush, stateRead, stateNamed, pfDisabled, parentDetached, release
    }

    /// The operation that meets the failure point.
    enum Path: String, CaseIterable, Sendable {
        /// A connected apply after a port edit; its failure recovers through the fail-closed path.
        case apply
        /// Token acquisition with pf disabled from outside.
        case token
        /// Liveness repair after the daemon's reference disappeared.
        case liveness
        /// A disconnect straight from the translating connected phase.
        case disconnect
    }

    /// What the anchor holds after the operation.
    enum Anchor: Sendable { case blocking, connected, empty }

    struct Outcome {
        let fails: Bool
        let anchor: Anchor
        /// The verifier holds the blocking text, so a later canary may measure blocked; otherwise it has no text.
        let blockedAllowed: Bool
        /// The sources' states are still to be killed, so the next load kills them.
        let pending: Bool
    }

    struct Case: Sendable, CustomTestStringConvertible {
        let path: Path, point: Point
        var testDescription: String {
            "\(path.rawValue) \(point.rawValue)"
        }
    }

    static func fails(_ anchor: Anchor, blocked: Bool = false, pending: Bool = true) -> Outcome {
        Outcome(fails: true, anchor: anchor, blockedAllowed: blocked, pending: pending)
    }

    static let applyOutcomes: [Point: Outcome] = [
        .natCommit: fails(.blocking, blocked: true, pending: false),
        .natReadBack: fails(.blocking, blocked: true, pending: false),
        .blockingLoadOnce: fails(.blocking, blocked: true, pending: false),
        .blockingLoad: fails(.connected),
        .blockingReadBack: fails(.blocking),
        .kill: fails(.blocking, blocked: true, pending: false),
        .interfaceFlush: fails(.blocking),
        .stateRead: fails(.blocking),
        .stateNamed: fails(.blocking),
        .pfDisabled: fails(.blocking, pending: false),
        .parentDetached: fails(.blocking, pending: false),
    ]

    /// Token acquisition and liveness repair: a verified blocking load with clean states succeeds. They load once and
    /// fail; their callers retry.
    static let blockingOutcomes: [Point: Outcome] = [
        .blockingLoadOnce: fails(.connected),
        .blockingLoad: fails(.connected),
        .blockingReadBack: fails(.blocking),
        .kill: Outcome(fails: false, anchor: .blocking, blockedAllowed: true, pending: false),
        .interfaceFlush: fails(.blocking),
        .stateRead: fails(.blocking),
        .stateNamed: fails(.blocking),
    ]

    /// A disconnect ends empty only after the verified clean-up, and releases last; otherwise on (b) or (c). A blocking
    /// load that fails once is retried by the fail-closed recovery, which ends on a verified (b).
    static let disconnectOutcomes: [Point: Outcome] = [
        .blockingLoadOnce: fails(.blocking, blocked: true, pending: false),
        .blockingLoad: fails(.connected),
        .blockingReadBack: fails(.blocking),
        .kill: Outcome(fails: false, anchor: .empty, blockedAllowed: false, pending: false),
        .interfaceFlush: fails(.blocking),
        .stateRead: fails(.blocking),
        .stateNamed: fails(.blocking),
        .release: fails(.blocking, blocked: true, pending: false),
    ]

    static func outcomes(_ path: Path) -> [Point: Outcome] {
        switch path {
        case .apply: applyOutcomes
        case .token, .liveness: blockingOutcomes
        case .disconnect: disconnectOutcomes
        }
    }

    static let cases: [Case] = Path.allCases.flatMap { path in
        Point.allCases.filter { outcomes(path)[$0] != nil }.map { Case(path: path, point: $0) }
    }

    static func underlay(_ name: String = "en0") -> UnderlaySnapshot {
        UnderlaySnapshot(
            v4: 4, v6: nil, resolvers: ["192.168.64.1"], interfaceNames: [name], interfaceV4Name: name,
            lanSubnets: [], ipv4Router: "192.168.64.1",
        )
    }

    static func modifiers(_ ports: [String], underlay: String = "en0") throws -> PolicyModifiers {
        try PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: Self.underlay(underlay),
            exclusionPorts: ports.map(PortExclusion.init),
        )
    }

    static func enforcer(_ system: PFNATSystem) async throws -> PolicyEnforcer {
        let enforcer = try PolicyEnforcer(
            runner: PFCtl(system: system), journal: PFMemoryJournal(),
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
            canaryProbe: { @Sendable in await system.probe() },
        )
        var profile = try ControllerHarness.makeProfile()
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        profile.interface.dns = try [DNSServer("10.77.0.1")]
        try await enforcer.configureProfile(profile)
        try await enforcer.setModifiers(Self.modifiers(["6881-6889/udp", "1911"]))
        return enforcer
    }

    /// The failure point's faults. On the apply path the points after the connected load use the tunnel table read that
    /// follows it to fail the apply.
    static let faults: [Point: @Sendable (PFNATSystem) async -> Void] = [
        .natCommit: { await $0.failNATCommits() },
        .natReadBack: { await $0.inject(.natMismatch) },
        .blockingLoadOnce: { await $0.failBlockingLoads(1) },
        .blockingLoad: { await $0.failBlockingLoads() },
        .blockingReadBack: { await $0.failBlockingFilterReads() },
        .kill: { await $0.failKills(.max) },
        .interfaceFlush: { await $0.failKills(.max); await $0.failFlush(on: "en0") },
        .stateRead: { await $0.failKills(.max); await $0.failStateReads() },
        .stateNamed: { system in
            await system.failKills(.max); await system.flushOutcome(.leavesStates)
            await system.seedState("en0 udp 192.168.64.2:1911 (10.77.0.2:1911) -> 1.1.1.1:3478       MULTIPLE:SINGLE")
        },
        .pfDisabled: { await $0.breakEvaluationOnNATLoad(.pfDisabled) },
        .parentDetached: { await $0.breakEvaluationOnNATLoad(.parentDetached) },
        .release: { await $0.failRelease() },
    ]

    static let afterConnectedLoad: Set<Point> = [
        .blockingLoadOnce, .blockingLoad, .blockingReadBack, .kill, .interfaceFlush, .stateRead, .stateNamed,
    ]

    static func translates(_ text: String) -> Bool {
        ["nat on", "route-to", "reply-to", " tag ", "tagged"].contains { text.contains($0) }
    }

    static func isBlocking(_ text: String) -> Bool {
        !text.isEmpty && !translates(text) && !text.contains("on utun4") && text.hasSuffix(PFNATSystem.finalDrop + "\n")
    }

    /// Runs the path's operation with the point's faults in place.
    static func run(_ item: Case, _ enforcer: PolicyEnforcer, _ system: PFNATSystem) async throws {
        let inject = try #require(Self.faults[item.point])
        await inject(system)
        switch item.path {
        case .apply:
            if Self.afterConnectedLoad.contains(item.point) {
                await system.inject(.tableError)
            }
            let underlay = item.point == .interfaceFlush ? "en1" : "en0"
            try await enforcer.setModifiers(Self.modifiers(["1912"], underlay: underlay))
            try await enforcer.apply(connected)
        case .token:
            await system.disable()
            _ = try await enforcer.acquireToken(existing: "99")
        case .liveness:
            await system.dropReference()
            _ = try await enforcer.repairLiveness()
        case .disconnect:
            try await enforcer.apply(.disconnected)
        }
    }

    @Test(arguments: cases)
    func `every failure point on every blocking path keeps the invariant and publishes only verified clean states`(
        item: Case,
    ) async throws {
        let system = PFNATSystem()
        let enforcer = try await Self.enforcer(system)
        // (a): the full connected ruleset, loaded and read back, measured protected.
        try await enforcer.apply(connected)
        let first = await system.committed
        #expect(await system.loaded == first && first.contains("nat on") && first.hasSuffix(PFNATSystem.finalDrop + "\n"))
        #expect(await enforcer.verification() == .protected)

        let outcome = try #require(Self.outcomes(item.path)[item.point])
        let start = await system.calls.count
        if outcome.fails {
            await #expect(throws: DaemonFailure.self) { try await Self.run(item, enforcer, system) }
            #expect(await enforcer.verification() == .unknown)
        } else {
            try await Self.run(item, enforcer, system)
        }
        #expect(await system.violations == [])

        let loaded = await system.loaded, committed = await system.committed
        let calls = await Array(system.calls[start...]), anchors = await Array(system.anchorAfter[start...])
        switch outcome.anchor {
        case .blocking:
            #expect(Self.isBlocking(loaded))
        case .connected:
            #expect(loaded == committed && loaded.contains("nat on"))
            #expect(item.path == .apply ? loaded.contains("port 1912") : loaded == first)
        case .empty:
            #expect(loaded.isEmpty)
            #expect(await enforcer.verification() == .unprotected)
        }
        try await Self.published(outcome, enforcer, calls: calls, anchors: anchors)
        if item.point == .interfaceFlush, item.path == .apply {
            let failed = try #require(calls.lastIndex(of: ["-i", "en0", "-F", "states"]))
            #expect(calls[failed...].contains(["-i", "en1", "-F", "states"]))
            #expect(calls[failed...].contains(["-s", "states"]))
        }
        if item.point == .pfDisabled || item.point == .parentDetached {
            // Not repaired: no enable and no main ruleset load.
            #expect(!calls.contains(["-e"]) && !calls.contains(["-E"]))
            #expect(!calls.contains { $0.contains("-f") && !$0.contains("com.apple/wgex") })
        }
        if outcome.anchor != .empty {
            try await Self.reported(outcome, enforcer, system)
        }
        try await Self.recovers(outcome, enforcer, system)
    }

    /// The verifier holds the blocking text only after the NAT state clean-up was read back clean following the blocking
    /// commit that left translation; on every other outcome it holds no text (or the empty disconnected one). A later
    /// blocking reload (M08-T19 R2: the one after a failed release, which comes after the empty commit) follows only texts
    /// without translation, so no new state can name a source.
    static func published(_ outcome: Outcome, _ enforcer: PolicyEnforcer, calls: [[String]], anchors: [String]) async throws {
        let text = await enforcer.verifierText()
        switch (outcome.anchor, outcome.blockedAllowed) {
        case (.empty, _): #expect(text == "")
        case (_, false): #expect(text == nil)
        case (_, true):
            let published = try #require(text)
            #expect(isBlocking(published))
            let left = calls.indices.last { anchors[$0].contains("nat on") } ?? -1
            let commit = try #require(calls.indices.first {
                $0 > left && calls[$0] == ["-o", "none", "-a", "com.apple/wgex", "-f", "-"] && isBlocking(anchors[$0])
            })
            #expect(calls[commit...].contains(["-s", "states"]))
        }
    }

    /// Blocked only when allowed; otherwise no measurement at all until a fresh load. Never protected.
    static func reported(_ outcome: Outcome, _ enforcer: PolicyEnforcer, _ system: PFNATSystem) async throws {
        let before = await system.calls.count
        await system.probe()
        if outcome.blockedAllowed {
            _ = try await enforcer.verifyCanary(after: 0)
            #expect(await enforcer.verification() == .blocked)
            return
        }
        await #expect(throws: DaemonFailure.self) { _ = try await enforcer.verifyCanary(after: 0) }
        #expect(await !system.calls[before...].contains(["-a", "com.apple/wgex", "-vsr"]))
        #expect(await enforcer.verification() == .unknown)
    }

    /// With the faults healed the next connected load is protected again, and kills the sources still pending.
    static func recovers(_ outcome: Outcome, _ enforcer: PolicyEnforcer, _ system: PFNATSystem) async throws {
        await system.heal()
        let before = await system.calls.count
        try await enforcer.apply(connected)
        #expect(await enforcer.verification() == .protected)
        #expect(await system.violations == [])
        let killed = await system.calls[before...].contains(["-k", "10.77.0.2"])
        #expect(killed == outcome.pending)
    }

    /// R4 disconnect, M08-T19 R2 order: the blocking text, then the verified state clean-up, then the empty text, and the
    /// release last.
    @Test
    func `a disconnect from translation commits the blocking text before the empty one`() async throws {
        let system = PFNATSystem()
        let enforcer = try await Self.enforcer(system)
        try await enforcer.apply(connected)
        let start = await system.calls.count
        try await enforcer.apply(.disconnected)
        let calls = await Array(system.calls[start...]), anchors = await Array(system.anchorAfter[start...])
        let commits = calls.indices.filter { calls[$0] == ["-o", "none", "-a", "com.apple/wgex", "-f", "-"] }
        #expect(commits.count == 2)
        let blocking = try #require(commits.first), empty = try #require(commits.last)
        #expect(Self.isBlocking(anchors[blocking]) && anchors[empty].isEmpty)
        let kill = try #require(calls.firstIndex(of: ["-k", "10.77.0.2"]))
        let read = try #require(calls.lastIndex(of: ["-s", "states"]))
        let release = try #require(calls.firstIndex(of: ["-X", "99"]))
        #expect(blocking < kill && kill < read && read < empty && empty < release)
        #expect(await enforcer.verification() == .unprotected)
        #expect(await system.violations == [])
    }
}

private let connected = PacketFilterPolicy.connected(interfaceName: "utun4", endpoints: [])
