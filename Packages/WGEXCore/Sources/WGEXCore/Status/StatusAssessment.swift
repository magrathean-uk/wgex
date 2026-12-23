// SPDX-License-Identifier: MIT

import Foundation

/// The one place that decides what a status means for the user and what they can do next (docs/protection-semantics.md).
/// The Mac window, the menu bar, the iPhone, iPad and Apple TV pages and the `wgex` command line all take their state,
/// headline and next action from here, so the same status never reads differently on two surfaces.
public struct StatusAssessment: Sendable, Hashable {
    /// The platform decides what can be claimed: Apple TV cannot enforce a kill switch, so it never reports "blocked".
    public enum Platform: String, CaseIterable, Sendable, Hashable { case mac, iOS, tvOS }

    /// How current the report behind the status is.
    public enum Freshness: Sendable, Hashable {
        case fresh
        /// Nothing has been received since the app started.
        case neverReceived
        /// The last report is too old to claim anything.
        case stale
    }

    /// Where the user stands. `active`, `blocked`, `unverified` and `stale` are the four a status line must keep apart.
    public enum Standing: String, CaseIterable, Sendable, Hashable {
        /// A verified tunnel carries traffic.
        case active
        /// Being set up, or set up with a server that has not answered yet (`TunnelStatus.awaitsFirstHandshake`).
        case connecting
        case reconnecting
        /// The kill switch is blocking traffic outside the tunnel.
        case blocked
        /// Mac: protection is suspended for a bounded sign-in window.
        case signInWindow
        /// Traffic leaves outside the tunnel.
        case unprotected
        /// This device cannot enforce protection.
        case unsupported
        /// A report arrived but protection could not be verified.
        case unverified
        /// The report is too old, or the service is silent: nothing can be claimed.
        case stale
    }

    /// What the user can do about it; the same titles everywhere.
    public enum NextAction: String, CaseIterable, Sendable, Hashable {
        case connect, disconnect, cancel, reconnect, endCaptiveWindow, checkAgain

        public var title: String {
            switch self {
            case .connect: UserStrings.connect
            case .disconnect: UserStrings.disconnect
            case .cancel: UserStrings.cancel
            case .reconnect: UserStrings.reconnect
            case .endCaptiveWindow: UserStrings.endCaptiveWindow
            case .checkAgain: UserStrings.checkAgain
            }
        }
    }

    public let standing: Standing
    public let nextAction: NextAction
    /// Short statement of the standing. Fixed words only.
    public let headline: String
    /// The one status word of the menu's Status line, the sidebar, the tunnel page and `wgex status`.
    public let stateWord: String

    /// - Parameters:
    ///   - reporterSilent: the service or extension stopped reporting, so the status cannot be trusted even if it arrived.
    public init(status: TunnelStatus, platform: Platform, freshness: Freshness = .fresh, reporterSilent: Bool = false) {
        let unclaimable = freshness != .fresh || reporterSilent
        let standing: Standing = freshness == .stale
            ? .stale : (freshness == .neverReceived ? .unverified : Self.standing(of: status, platform: platform))
        self.standing = standing
        nextAction = Self.nextAction(standing, status: status, unclaimable: unclaimable)
        headline = Self.headline(standing, status: status)
        stateWord = Self.stateWord(standing, status: status)
    }

    // MARK: - Standing

    private static func standing(of status: TunnelStatus, platform: Platform) -> Standing {
        if let operation = inFlight(status) {
            return operation
        }
        switch status.protection {
        // On iPhone and iPad the system itself reports the phase, so a tunnel on its way up reads as that and claims nothing
        // about traffic meanwhile. Elsewhere a report without protection proves no phase either.
        case .unknown: return platform == .iOS ? comingUp(status.phase) ?? .unverified : .unverified
        case .captiveWindow: return platform == .mac ? .signInWindow : .unverified
        case .protected, .blocked, .unprotected, .unsupported: break
        }
        // The rules hold, but nothing proves the server is there yet.
        if case .active = status.phase, status.protection == .protected, status.awaitsFirstHandshake { return .connecting }
        return comingUp(status.phase) ?? settled(status.protection, platform: platform)
    }

    /// A start or reconnect the service is still working on is shown as such whatever the last protection was.
    private static func inFlight(_ status: TunnelStatus) -> Standing? {
        guard status.serviceResponding, status.operationInFlight else { return nil }
        return comingUp(status.phase)
    }

    private static func comingUp(_ phase: TunnelPhase) -> Standing? {
        switch phase {
        case .preparing, .configuring: .connecting
        case .reasserting: .reconnecting
        case .idle, .active, .captiveWindow, .stopping, .failed: nil
        }
    }

    private static func settled(_ protection: ProtectionState, platform: Platform) -> Standing {
        switch protection {
        case .protected: .active
        case .blocked: platform == .tvOS ? .unverified : .blocked
        case .unprotected: .unprotected
        case .unsupported: .unsupported
        case .captiveWindow, .unknown: .unverified
        }
    }

    // MARK: - Next action

    private static func nextAction(_ standing: Standing, status: TunnelStatus, unclaimable: Bool) -> NextAction {
        let stopping = if case .stopping = status.phase { true } else { false }
        switch standing {
        case .active, .reconnecting: return .disconnect
        case .connecting: return status.awaitsFirstHandshake ? .disconnect : .cancel
        case .signInWindow: return .endCaptiveWindow
        case .unprotected, .unsupported:
            // A tunnel that failed is tried again, also when the failure blocks nothing.
            let start = standing == .unprotected && status.phase.isFailed ? NextAction.reconnect : .connect
            // A stopping tunnel offers the way out, never a second connect.
            return stopping || (standing == .unsupported && status.phase.isActive) ? .disconnect : start
        case .blocked:
            if case .failed = status.phase { return .disconnect }
            return .reconnect
        case .stale: return .checkAgain
        case .unverified:
            // A responding service says what the tunnel is doing; the phase then decides the action.
            guard status.serviceResponding, !unclaimable else { return .checkAgain }
            return phaseAction(status.phase)
        }
    }

    private static func phaseAction(_ phase: TunnelPhase) -> NextAction {
        switch phase {
        case .idle: .connect
        case .preparing, .configuring: .cancel
        case .active, .reasserting, .stopping: .disconnect
        case .captiveWindow: .endCaptiveWindow
        case .failed(_, blockedByPolicy: true, _): .disconnect
        case .failed: .reconnect
        }
    }

    // MARK: - Words

    private static func stateWord(_ standing: Standing, status: TunnelStatus) -> String {
        let stopping = if case .stopping = status.phase { true } else { false }
        switch standing {
        case .active: return stopping ? StatusWords.deactivating : StatusWords.active
        case .connecting: return StatusWords.activating
        case .reconnecting: return StatusWords.reconnectingState
        case .blocked: return StatusWords.trafficBlocked
        case .signInWindow: return StatusWords.unprotected
        case .unprotected:
            if stopping { return StatusWords.deactivating }
            return status.phase == .idle ? UserStrings.inactive : StatusWords.notProtected
        case .unsupported: return stopping ? StatusWords.deactivating : headline(standing, status: status)
        case .unverified, .stale: return StatusWords.unknown
        }
    }

    private static func headline(_ standing: Standing, status: TunnelStatus) -> String {
        switch standing {
        case .active: StatusWords.protected
        case .connecting: status.awaitsFirstHandshake ? StatusWords.waitingForServer : StatusWords.connecting
        case .reconnecting: StatusWords.reconnecting
        case .blocked: StatusWords.trafficBlocked
        case .signInWindow: StatusWords.signInToThisNetwork
        case .unprotected: StatusWords.unprotected
        case .unsupported:
            if case .active = status.phase { StatusWords.connected } else { StatusWords.notConnected }
        case .unverified: StatusWords.protectionCannotBeVerified
        case .stale: UserStrings.serviceNotResponding
        }
    }
}

private extension TunnelPhase {
    var isActive: Bool {
        if case .active = self { true } else { false }
    }

    var isFailed: Bool {
        if case .failed = self { true } else { false }
    }
}

/// Words shared by every surface that states a standing. The Mac strings and the command line both read these.
public enum StatusWords {
    public static let protected = UserStrings.protected
    public static let unprotected = UserStrings.unprotected
    public static let connecting = "Connecting"
    public static let waitingForServer = "Waiting for the server"
    public static let reconnecting = "Reconnecting"
    public static let trafficBlocked = "Traffic blocked"
    public static let signInToThisNetwork = "Sign in to this network"
    public static let protectionCannotBeVerified = "Protection cannot be verified"
    public static let active = "Active"
    public static let activating = "Activating…"
    public static let reconnectingState = "Reconnecting…"
    public static let deactivating = "Deactivating…"
    public static let notProtected = "Not protected"
    public static let unknown = "Unknown"
    public static let connected = "Connected"
    public static let notConnected = "Not connected"
}
