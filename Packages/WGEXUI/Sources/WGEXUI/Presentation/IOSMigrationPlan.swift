// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// Where first-run setup, with its guided migration off the official WireGuard app, stands. It is saved with the app's
/// preferences, so a relaunch resumes the run. It holds no secrets: only step names, tunnel ids and the names of the tunnels
/// that were left out of an import.
public nonisolated struct IOSMigrationProgress: Codable, Hashable, Sendable {
    public enum Phase: String, Codable, Sendable {
        /// The run is on screen.
        case running
        /// Finish Later: the run is left as it is and resumes at the next launch.
        case paused
        /// Stop Migration: the run ended on purpose. Tunnels already added stay.
        case stopped
        /// The last step was finished.
        case completed
    }

    /// The answer to the one question on the import step: whether the tunnels come from the WireGuard app on this device.
    public enum Origin: String, Codable, Sendable {
        case unanswered, wireGuardApp, elsewhere
    }

    public private(set) var phase: Phase
    /// The step to resume at, by name.
    public private(set) var stepName: String
    /// The tunnels the run did not bring in: those that existed when it began and those added after it was finished. A
    /// tunnel not in this list was brought in by the run.
    public private(set) var baseline: [UUID]
    /// Imported tunnels whose kill switch was saved on, so a retry does not repeat them.
    public private(set) var killSwitchApplied: [UUID]
    /// The person's choice on the kill switch step. The choice is kept even while no save has been made.
    public private(set) var killSwitchChosen: Bool
    /// Tunnels still waiting for the kill switch: it is saved only after the tunnel's first successful connection.
    public private(set) var killSwitchPending: [UUID]
    /// Pending tunnels whose save failed. They stay listed, and visible, until a later launch saves them.
    public private(set) var killSwitchFailed: [UUID]
    /// True once the one-time suggestion to delete the old WireGuard tunnels was shown.
    public private(set) var suggestionShown: Bool
    /// Imported tunnels that passed the first-connect self-test. The kill switch and the clean-up suggestion wait for it.
    public private(set) var selfTestPassed: [UUID]
    /// Where the tunnels come from. Only `wireGuardApp` brings the advice about that app: turning it off, going back to it
    /// and deleting its tunnels.
    public private(set) var origin: Origin
    /// Names of tunnels an import of this run held but did not add: left unticked, refused or cancelled.
    public private(set) var leftOut: [String]

    /// A new run, started with the tunnels that already exist.
    public init(existing: [UUID]) {
        phase = .running; stepName = IOSOnboardingStep.bringTunnels.name; baseline = existing
        killSwitchApplied = []; killSwitchChosen = false; killSwitchPending = []; killSwitchFailed = []
        suggestionShown = false; selfTestPassed = []
        origin = .unanswered; leftOut = []
    }

    /// Saved files from before the kill switch was deferred have none of the new keys. Those from before the question about
    /// the WireGuard app were written by a run that treated every tunnel as moved from it.
    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        phase = try values.decode(Phase.self, forKey: .phase)
        stepName = try values.decode(String.self, forKey: .stepName)
        baseline = try values.decode([UUID].self, forKey: .baseline)
        killSwitchApplied = try values.decodeIfPresent([UUID].self, forKey: .killSwitchApplied) ?? []
        killSwitchChosen = try values.decodeIfPresent(Bool.self, forKey: .killSwitchChosen) ?? false
        killSwitchPending = try values.decodeIfPresent([UUID].self, forKey: .killSwitchPending) ?? []
        killSwitchFailed = try values.decodeIfPresent([UUID].self, forKey: .killSwitchFailed) ?? []
        suggestionShown = try values.decodeIfPresent(Bool.self, forKey: .suggestionShown) ?? false
        selfTestPassed = try values.decodeIfPresent([UUID].self, forKey: .selfTestPassed) ?? []
        origin = try values.decodeIfPresent(Origin.self, forKey: .origin) ?? .wireGuardApp
        leftOut = try values.decodeIfPresent([String].self, forKey: .leftOut) ?? []
    }

    /// Whether the advice about the WireGuard app applies.
    public var isFromWireGuard: Bool { origin == .wireGuardApp }

    public mutating func answer(_ origin: Origin) { self.origin = origin }

    /// Records tunnels an import held but did not add, until the run ends: those added while it is left for later belong to
    /// it too.
    public mutating func leaveOut(_ names: [String]) {
        guard resumesOnLaunch else { return }
        for name in names where !leftOut.contains(name) {
            leftOut.append(name)
        }
    }

    /// The tunnels still left out: one added later under the same name no longer is.
    public func stillLeftOut(knownNames: [String]) -> [String] {
        leftOut.filter { !knownNames.contains($0) }
    }

    /// The step the first-run screen opens at: the saved one for a run that comes back, otherwise the start.
    public var entryStep: IOSOnboardingStep { resumesOnLaunch ? step : .welcome }

    /// Left for later and not finished: Settings and the home list offer Finish setting up.
    public var isUnfinished: Bool { phase == .paused }

    public var step: IOSOnboardingStep { IOSOnboardingStep(name: stepName) ?? .bringTunnels }

    /// A run that is on screen or was left for later comes back at the next launch; a stopped or finished one does not.
    public var resumesOnLaunch: Bool { phase == .running || phase == .paused }

    /// The tunnels this run brought in, in the order given.
    public func imported(in ids: [UUID]) -> [UUID] {
        ids.filter { !baseline.contains($0) }
    }

    /// A tunnel added once the run is finished is none of its imports: it is neither tested as one nor waited for by the
    /// clean-up suggestion. One added while the run waits for later still belongs to it.
    public mutating func added(_ id: UUID) {
        if phase == .completed, !baseline.contains(id) { baseline.append(id) }
    }

    public mutating func moved(to step: IOSOnboardingStep) {
        guard resumesOnLaunch else { return }
        stepName = step.name; phase = .running
    }

    public mutating func finishLater() { if phase == .running { phase = .paused } }
    /// Stopping ends the run, and with it any kill switch still waiting for a connection.
    public mutating func stop() {
        phase = .stopped
        killSwitchPending = []; killSwitchFailed = []
    }

    public mutating func complete() { phase = .completed }
    public mutating func resume() { if phase == .paused { phase = .running } }

    /// Records the kill switch step. On, every imported tunnel not yet done waits for its first connection; off, none do.
    public mutating func chooseKillSwitch(_ on: Bool, imported: [UUID]) {
        killSwitchChosen = on
        killSwitchPending = on ? imported.filter { !killSwitchApplied.contains($0) } : []
        killSwitchFailed = killSwitchFailed.filter { killSwitchPending.contains($0) }
    }

    public mutating func appliedKillSwitch(to id: UUID) {
        if !killSwitchApplied.contains(id) { killSwitchApplied.append(id) }
        killSwitchPending.removeAll { $0 == id }
        killSwitchFailed.removeAll { $0 == id }
    }

    /// A save that failed keeps the tunnel pending and marks it, so the failure stays visible.
    public mutating func failedKillSwitch(for id: UUID) {
        if killSwitchPending.contains(id), !killSwitchFailed.contains(id) { killSwitchFailed.append(id) }
    }

    /// How many tunnels still show a failed kill switch save; tunnels that no longer exist are not counted.
    public func failedKillSwitchCount(knownIDs: [UUID]) -> Int {
        killSwitchFailed.filter { knownIDs.contains($0) }.count
    }

    public mutating func shownSuggestion() { suggestionShown = true }

    /// Whether `id` is a tunnel this run brought in that has not passed the first-connect self-test. A stopped run is over:
    /// its tunnels are ordinary ones. Passing is final; a failed or interrupted test leaves the tunnel due, so the next
    /// connection tests it again.
    public func selfTestDue(for id: UUID) -> Bool {
        phase != .stopped && !baseline.contains(id) && !selfTestPassed.contains(id)
    }

    public mutating func passedSelfTest(_ id: UUID) {
        if !selfTestPassed.contains(id) { selfTestPassed.append(id) }
    }

    /// Whether the one-time suggestion to delete the old WireGuard tunnels is due: the run moved tunnels off the WireGuard
    /// app, was finished, has not suggested yet, and one of its tunnels is connected. `connectedID` is the tunnel that is up
    /// on a current report. The suggestion waits until every tunnel the run brought in has passed the self-test: an untested
    /// one may still need its original.
    public func suggestsCleanup(connectedID: UUID?, knownIDs: [UUID]) -> Bool {
        guard phase == .completed, isFromWireGuard, !suggestionShown, let id = connectedID else { return false }
        let brought = imported(in: knownIDs)
        return brought.contains(id) && !brought.contains { selfTestDue(for: $0) }
    }
}

/// The two things the person confirms on the Turn off WireGuard step. Nothing on iOS can see another app's VPN or its
/// On-Demand setting, so only the person's confirmation lets Continue through.
public nonisolated struct IOSTurnOffConfirmation: Equatable, Sendable {
    public var tunnelOff = false
    public var onDemandOff = false
    public init() {}
    public var canContinue: Bool { tunnelOff && onDemandOff }
}

/// A hint, never proof, that some VPN is up. It is read from interface names the system lists. System interfaces can have
/// these names on a clean device, and a tunnel that is momentarily down shows nothing, so it can be wrong both ways.
public nonisolated enum IOSVPNHint {
    private static let prefixes = ["ipsec", "ppp", "utun"]

    public static func seemsActive(interfaceNames: [String], usesOtherInterface: Bool) -> Bool {
        usesOtherInterface || interfaceNames.contains { name in prefixes.contains { name.hasPrefix($0) } }
    }

    /// The hint never changes whether Continue is allowed.
    public static func canContinue(_ confirmation: IOSTurnOffConfirmation, hint _: Bool) -> Bool {
        confirmation.canContinue
    }
}

/// The kill switch offer: one switch, off by default. It is applied to each tunnel the run brought in only after that
/// tunnel has connected, so a tunnel that cannot connect never ends up blocking all traffic.
public nonisolated enum IOSMigrationKillSwitch {
    /// The policy with the kill switch on and nothing else changed.
    public static func armed(_ policy: ProtectionPolicy) -> ProtectionPolicy {
        var copy = policy
        copy.killSwitch = true
        return copy
    }

    /// What the app has seen of the tunnel that is on, as far as proving a connection goes.
    public struct Observation: Equatable, Sendable {
        public var profileID: UUID?
        /// The tunnel reports itself connected, not only starting.
        public var isActive: Bool
        /// The status report is current, not waiting or interrupted.
        public var reportIsCurrent: Bool
        /// The latest handshake the status or a live sample reports.
        public var handshake: Date?

        public init(profileID: UUID?, isActive: Bool, reportIsCurrent: Bool, handshake: Date?) {
            self.profileID = profileID; self.isActive = isActive
            self.reportIsCurrent = reportIsCurrent; self.handshake = handshake
        }
    }

    /// The tunnel whose kill switch should be saved now, or nil. A tunnel qualifies when it is pending, still exists, is
    /// connected on a current report with a handshake newer than when this connection began, and has not been tried in this
    /// launch. One try per tunnel per launch means a failed save is retried at the next launch, not in a loop.
    ///
    /// `pending` is every tunnel waiting for its kill switch (the migration's and the first-tunnel offer's). `untested` is
    /// the migrated tunnels that have not passed the self-test: arming the kill switch under a test that may fail would
    /// black-hole the device, so such a tunnel is never due.
    public static func due(
        pending: [UUID], untested: Set<UUID> = [], observation: Observation, connectionStart: Date?,
        attempted: Set<UUID>, knownIDs: [UUID],
    ) -> UUID? {
        guard let id = observation.profileID, observation.isActive, observation.reportIsCurrent,
              let start = connectionStart, let handshake = observation.handshake, handshake > start,
              pending.contains(id), !untested.contains(id), knownIDs.contains(id), !attempted.contains(id)
        else { return nil }
        return id
    }
}

/// When the tunnel that is on began this connection: the system's own connected date for that tunnel, not the moment this
/// app first saw it, so a tunnel started from Settings or on demand while WGEX was away, or a relaunch during the test, is
/// judged by its own handshake. It starts over when the tunnel goes off or another one takes over, so an older tunnel's
/// handshake never counts as this connection's. When the connected date is unknown a handshake from the last three minutes
/// counts.
public nonisolated struct IOSMigrationConnectionStart: Equatable, Sendable {
    public private(set) var profileID: UUID?
    public private(set) var startedAt: Date?

    /// How far back a handshake counts when the system gives no connected date.
    public static let unknownStartWindow: TimeInterval = 180
    /// The system marks a tunnel connected around its first handshake, and which comes first is not specified; a sample
    /// only ever reports the running session's own handshake, so a few seconds of slack cannot admit an older session's.
    public static let connectedDateSlack: TimeInterval = 5

    public init() {}

    /// `on` is the tunnel that is up or on its way up, nil when none is. A tunnel that is new here has no start yet: none is
    /// published until `resolve` has the system's answer, so nothing is judged from a guess that the answer then replaces.
    public mutating func observe(on: UUID?) {
        if on != profileID {
            profileID = on
            startedAt = nil
        }
    }

    /// The system's connected date for `on`, once the lookup has answered: nil means it knows none, and only then does the
    /// fallback window count. A date for a tunnel that is no longer the observed one is dropped.
    public mutating func resolve(on: UUID, now: Date, connectedAt: Date?) {
        guard on == profileID else { return }
        startedAt = connectedAt.map { $0 - Self.connectedDateSlack } ?? now - Self.unknownStartWindow
    }

    public func start(for id: UUID?) -> Date? {
        id != nil && id == profileID ? startedAt : nil
    }
}

/// What the home list says about an unfinished or failed migration.
public nonisolated enum IOSMigrationHome {
    public static func offersFinish(_ progress: IOSMigrationProgress?) -> Bool {
        progress?.isUnfinished ?? false
    }

    public static func failedKillSwitchCount(_ progress: IOSMigrationProgress?, knownIDs: [UUID]) -> Int {
        progress?.failedKillSwitchCount(knownIDs: knownIDs) ?? 0
    }
}
