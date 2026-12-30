// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// Add and Activate on iPhone and iPad: saving and starting are two outcomes, each reported on its own.
public struct IOSImportOutcome: Equatable, Sendable {
    public enum Start: Equatable, Sendable {
        case starting
        /// The start was requested; live status says whether it came up, and a handshake whether the server answered.
        case connecting
        /// The server answered: a handshake of this connection was seen.
        case started
        /// The tunnel was on, then the connection changed to another one of WGEX's tunnels before the server had answered. The
        /// name is nil for a tunnel that is not in the list.
        case replaced(by: String?)
        /// The tunnel is on and no handshake came in time. `quiet` is a tunnel for which that is normal.
        case noReply(quiet: Bool)
        /// The start did not happen, or the tunnel was on (`isUp`) and went off before the server had answered; `connection` says
        /// why, when that is known, and what is connected now.
        case failed(connection: String)
        /// Another tunnel came up during the save, and the person did not agree to turn it off; `connection` as above.
        case notStarted(connection: String)
    }

    public let profileID: UUID
    public let name: String
    public var start: Start
    /// The tunnel that was running before the switch, if any; names what is connected when the start fails later.
    public let previousName: String?
    /// True once live status showed this tunnel on its way up, so a later idle means the start did not hold.
    public private(set) var sawProgress = false
    /// True once live status showed this tunnel on. The system says so as soon as the settings are applied, whether or not the
    /// server answers.
    public private(set) var isUp = false

    public init(profileID: UUID, name: String, start: Start, previousName: String? = nil) {
        self.profileID = profileID; self.name = name; self.start = start; self.previousName = previousName
    }

    /// Follows live status for this tunnel after the start was requested. Only a status that names this tunnel, or none
    /// while it was the one asked for, should be passed in.
    public mutating func observe(_ phase: TunnelPhase) {
        guard isAwaited else { return }
        switch phase {
        case .active:
            sawProgress = true
            isUp = true
        case let .failed(reason, _, _):
            fail(reason)
        case .idle:
            if sawProgress { fail(nil) }
        case .stopping:
            // The tunnel that ran before, on its way down: no step of this one.
            break
        default:
            sawProgress = true
        }
    }

    /// The start was requested and the server has not answered: the outcome is still open.
    public var isAwaited: Bool {
        switch start {
        case .replaced: false
        case .connecting, .noReply: true
        case .starting, .started, .failed, .notStarted: false
        }
    }

    /// The tunnel is on and only the server's answer is missing.
    public var awaitsReply: Bool { isAwaited && isUp }

    /// A handshake of this connection was seen, in time or late.
    public mutating func answered() {
        if awaitsReply { start = .started }
    }

    /// No handshake came in time. The wait goes on: a late one still counts.
    public mutating func unanswered(quiet: Bool) {
        if awaitsReply { start = .noReply(quiet: quiet) }
    }

    /// Live status names another tunnel, `name`, as the one that is on or on its way up. That ends the wait only once this one
    /// was on: before that it is a late report about the tunnel that ran before. The system can report this tunnel's end first.
    public mutating func observeOther(_ phase: TunnelPhase, name: String?) {
        guard awaitsReply || wentOff else { return }
        switch phase {
        case .idle, .failed, .stopping: break
        default: start = .replaced(by: name)
        }
    }

    /// The tunnel was on and went off again before the server had answered.
    private var wentOff: Bool {
        if case .failed = start { return isUp }
        return false
    }

    /// A split tunnel without a keepalive sends nothing until something uses one of its addresses, so no handshake is no sign
    /// of a fault there.
    public static func staysQuiet(_ profile: TunnelProfile) -> Bool {
        let allowed = profile.peers.flatMap(\.allowedIPs)
        let full = IPAddressRange.merged(allowed.filter { !$0.isIPv6 }).contains(.allIPv4)
            || IPAddressRange.merged(allowed.filter(\.isIPv6)).contains(.allIPv6)
        return !full && !profile.peers.contains { ($0.persistentKeepalive ?? 0) > 0 }
    }

    private mutating func fail(_ reason: TunnelError?) {
        let note = Self.connectionNote(previous: previousName, stoppedPrevious: previousName != nil, stopFailed: false)
        start = .failed(connection: Self.explained(reason, note))
    }

    /// The cause of a failed start, when one is known, before the note on what is connected now.
    public static func explained(_ reason: TunnelError?, _ note: String) -> String {
        [reason.flatMap(IOSFailureCopy.cause), note].compactMap(\.self).joined(separator: " ")
    }

    public var savedLine: String {
        "“\(name)” was saved."
    }

    public var startLine: String {
        switch start {
        case .starting: "Starting “\(name)”…"
        case .connecting: "Connecting…"
        case .started: "“\(name)” is active."
        case let .replaced(other?): "“\(name)” was on, then the connection changed to “\(other)”."
        case .replaced(nil): "“\(name)” was on, then the connection changed to another tunnel."
        case .noReply(quiet: true): "“\(name)” is on, no reply yet. \(PlatformStrings.noReplyQuietNote)"
        case .noReply(quiet: false): "“\(name)” is on, but the server has not answered."
        case let .failed(connection) where isUp: "“\(name)” was on, then it went off. It is saved and stays in the list. \(connection)"
        case let .failed(connection): "“\(name)” could not be started. It is saved and stays in the list. \(connection)"
        case let .notStarted(connection): "“\(name)” was not started. It stays in the list. \(connection)"
        }
    }

    public var isFinished: Bool {
        start != .starting
    }

    /// What is connected after a start that did not happen. `stoppedPrevious` is true when the running tunnel was turned
    /// off for the switch; `stopFailed` when that step itself failed and the running tunnel may still be up.
    public static func connectionNote(previous: String?, stoppedPrevious: Bool, stopFailed: Bool) -> String {
        if let previous, stopFailed {
            return "“\(previous)” could not be turned off and may still be connected."
        }
        if let previous, stoppedPrevious {
            return "“\(previous)” was turned off and nothing is connected. Protection is off."
        }
        if let previous {
            return "“\(previous)” is still connected."
        }
        return "Nothing is connected."
    }
}

/// Turning a tunnel on, or Add and Activate, while another one is running: both are named before anything is stopped or saved.
public struct IOSSwitchRequest: Equatable, Sendable {
    public let runningName: String
    public let incomingName: String
    /// False for a tunnel that is in the list already: it is only started.
    public let savesIncoming: Bool
    /// The running tunnel the question is about: two tunnels can have the same name, and each is a question of its own.
    public let runningID: UUID?

    public init(runningName: String, incomingName: String, savesIncoming: Bool = true, runningID: UUID? = nil) {
        self.runningName = runningName; self.incomingName = incomingName; self.savesIncoming = savesIncoming
        self.runningID = runningID
    }

    public var title: String {
        "Switch to “\(incomingName)”?"
    }

    public var message: String {
        "“\(runningName)” is connected. Only one tunnel can be active, so “\(runningName)” will be turned off and “\(incomingName)” \(savesIncoming ? "saved and started" : "started")."
    }

    public var confirmTitle: String {
        "Switch to “\(incomingName)”"
    }
}
