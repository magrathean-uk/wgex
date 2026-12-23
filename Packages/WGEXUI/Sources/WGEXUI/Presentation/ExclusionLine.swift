// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// One exclusion on the iPhone and iPad tunnel page with what is known about it. While the tunnel is not up nothing is
/// applied, so the line says only that it applies when connected; while it is up the state comes from the status report
/// and never claims more than the report allows, and until the VPN extension has reported it is not known.
public struct ExclusionLine: Equatable, Sendable, Identifiable {
    public enum State: Equatable, Sendable {
        case appliesWhenConnected
        /// The tunnel is up and has not yet said what it does with its exclusions.
        case notKnown
        case applied
        /// Applied to IPv4 traffic only; the entry's IPv6 traffic stays in the tunnel.
        case ipv4Only
        case notApplied(Reason)
    }

    public enum Reason: Equatable, Sendable {
        case forceAllTraffic, portsUnsupported, notResolved
    }

    public let entry: String
    public let state: State

    public var id: String {
        entry
    }

    /// The state in words, shown under the entry.
    public var stateText: String {
        switch state {
        case .appliesWhenConnected: ExclusionStateCopy.appliesWhenConnected
        case .notKnown: ExclusionStateCopy.notKnown
        case .applied: ExclusionStateCopy.applied
        case .ipv4Only: ExclusionStateCopy.ipv4Only
        case let .notApplied(reason): ExclusionStateCopy.notApplied(reason)
        }
    }

    /// `report` is the status of this tunnel while it is up and has reported on its exclusions, and nil in every other case;
    /// `up` then tells a tunnel that has not reported from one that does not run.
    package static func lines(_ entries: [String], report: TunnelStatus?, up: Bool = false) -> [ExclusionLine] {
        entries.map { entry in
            guard let report else { return ExclusionLine(entry: entry, state: up ? .notKnown : .appliesWhenConnected) }
            if report.forceAllIgnoredExclusions.contains(entry) { return ExclusionLine(entry: entry, state: .notApplied(.forceAllTraffic)) }
            if report.unsupportedExclusionPorts
                .contains(entry) { return ExclusionLine(entry: entry, state: .notApplied(.portsUnsupported)) }
            if report.unsupportedIPv6ExclusionPorts.contains(entry) { return ExclusionLine(entry: entry, state: .ipv4Only) }
            if report.unresolvedExclusions.contains(entry) { return ExclusionLine(entry: entry, state: .notApplied(.notResolved)) }
            return ExclusionLine(entry: entry, state: .applied)
        }
    }
}

public nonisolated enum ExclusionStateCopy {
    public static let appliesWhenConnected = "Applies when connected"
    public static let notKnown = "Not known yet: the VPN extension has not reported on it."
    public static let applied = "Applied"
    public static let ipv4Only = "Applied to IPv4 only. Its IPv6 traffic stays in the tunnel."

    public static func notApplied(_ reason: ExclusionLine.Reason) -> String {
        switch reason {
        case .forceAllTraffic: "Not applied: Force all traffic is on."
        case .portsUnsupported: "Not applied: port exclusions are not supported on this device."
        case .notResolved: "Not applied: the name was not found or its addresses cannot be excluded, so its traffic stays in the tunnel."
        }
    }
}
