// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// Add and Activate on iPhone and iPad: saving and starting are two outcomes, each reported on its own.
public struct IOSImportOutcome: Equatable, Sendable {
    public enum Start: Equatable, Sendable {
        case starting
        /// The start was requested; live status decides whether it became active or failed.
        case connecting
        case started
        /// The start did not happen; `connection` says why, when that is known, and what is connected now.
        case failed(connection: String)
    }

    public let profileID: UUID
    public let name: String
    public var start: Start
    /// The tunnel that was running before the switch, if any; names what is connected when the start fails later.
    public let previousName: String?
    /// True once live status showed this tunnel on its way up, so a later idle means the start did not hold.
    public private(set) var sawProgress = false

    public init(profileID: UUID, name: String, start: Start, previousName: String? = nil) {
        self.profileID = profileID; self.name = name; self.start = start; self.previousName = previousName
    }

    /// Follows live status for this tunnel after the start was requested. Only a status that names this tunnel, or none
    /// while it was the one asked for, should be passed in.
    public mutating func observe(_ phase: TunnelPhase) {
        guard start == .connecting else { return }
        switch phase {
        case .active:
            start = .started
        case let .failed(reason, _, _):
            fail(reason)
        case .idle:
            if sawProgress { fail(nil) }
        default:
            sawProgress = true
        }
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
        case let .failed(connection): "“\(name)” could not be started. It is saved and stays in the list. \(connection)"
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

/// Add and Activate while another tunnel is running: named before anything is saved.
public struct IOSSwitchRequest: Equatable, Sendable {
    public let runningName: String
    public let incomingName: String

    public init(runningName: String, incomingName: String) {
        self.runningName = runningName; self.incomingName = incomingName
    }

    public var title: String {
        "Switch to “\(incomingName)”?"
    }

    public var message: String {
        "“\(runningName)” is connected. Only one tunnel can be active, so “\(runningName)” will be turned off and “\(incomingName)” saved and started."
    }

    public var confirmTitle: String {
        "Switch to “\(incomingName)”"
    }
}
