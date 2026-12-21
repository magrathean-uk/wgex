// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// Where a guided migration off the official WireGuard app stands. It is saved with the app's preferences, so a relaunch
/// resumes the run. It holds no tunnel data and no secrets, only step names and tunnel ids.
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

    public private(set) var phase: Phase
    /// The step to resume at, by name.
    public private(set) var stepName: String
    /// The tunnels that existed when the run began. A tunnel not in this list was brought in by the run.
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

    /// A new run, started with the tunnels that already exist.
    public init(existing: [UUID]) {
        phase = .running; stepName = IOSOnboardingStep.bringTunnels.name; baseline = existing
        killSwitchApplied = []; killSwitchChosen = false; killSwitchPending = []; killSwitchFailed = []
        suggestionShown = false
    }

    /// Saved files from before the kill switch was deferred have none of the new keys.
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

    /// Whether the one-time suggestion to delete the old WireGuard tunnels is due: the run was finished, brought a tunnel
    /// in, has not suggested yet, and a tunnel just connected for the first time since.
    public func suggestsCleanup(connected: Bool, knownIDs: [UUID]) -> Bool {
        phase == .completed && !suggestionShown && connected && !imported(in: knownIDs).isEmpty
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
    public static func due(
        progress: IOSMigrationProgress, observation: Observation, connectionStart: Date?,
        attempted: Set<UUID>, knownIDs: [UUID],
    ) -> UUID? {
        guard let id = observation.profileID, observation.isActive, observation.reportIsCurrent,
              let start = connectionStart, let handshake = observation.handshake, handshake > start,
              progress.killSwitchPending.contains(id), knownIDs.contains(id), !attempted.contains(id)
        else { return nil }
        return id
    }
}

/// When the tunnel that is on began this connection. It starts when the app first sees the tunnel on, and starts over
/// when the tunnel goes off or another one takes over, so an older handshake never counts as this connection's.
public nonisolated struct IOSMigrationConnectionStart: Equatable, Sendable {
    public private(set) var profileID: UUID?
    public private(set) var startedAt: Date?

    public init() {}

    /// `on` is the tunnel that is up or on its way up, nil when none is.
    public mutating func observe(on: UUID?, now: Date) {
        guard on != profileID else { return }
        profileID = on
        startedAt = on == nil ? nil : now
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
