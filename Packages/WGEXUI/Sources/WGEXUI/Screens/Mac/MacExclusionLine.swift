// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// One exclusion on the tunnel page's list with its state spelled out (DEC-087). While the tunnel is down every entry says
    /// "applies when connected"; while it is up each says "applied" or "not applied: <reason>" from the daemon's report, so an
    /// entry is never taken to work unless the report allows it.
    public struct MacExclusionLine: Equatable, Identifiable, Sendable {
        public enum State: Equatable, Sendable {
            case appliesWhenConnected
            case applied
            /// A host name with the addresses it stands for and who resolved it.
            case appliedResolved(addresses: [String], source: ExclusionResolution.Source)
            /// A port exclusion whose IPv4 traffic is excluded and whose IPv6 traffic stays in the tunnel.
            case appliedIPv4Only
            case notApplied(reason: String)
        }

        public let entry: String
        public let state: State

        public var id: String {
            entry
        }

        /// The state as shown beside the entry.
        public var stateText: String {
            switch state {
            case .appliesWhenConnected: MacStrings.exclusionAppliesWhenConnected
            case .applied: MacStrings.exclusionApplied
            case let .appliedResolved(addresses, source): "\(MacStrings.exclusionApplied): \(MacStrings.exclusionResolved(addresses, source))"
            case .appliedIPv4Only: MacStrings.exclusionAppliedIPv4Only
            case let .notApplied(reason): MacStrings.exclusionNotAppliedBecause(reason)
            }
        }

        /// What VoiceOver reads for the line.
        public var accessibilityText: String {
            "\(entry), \(stateText)"
        }

        /// The list for the entries. `report` is the daemon's status for this tunnel while it is up, nil while it is not.
        public static func lines(_ entries: [String], report: TunnelStatus?) -> [Self] {
            entries.map { entry in
                guard let report else { return Self(entry: entry, state: .appliesWhenConnected) }
                return Self(entry: entry, state: state(of: entry, in: report))
            }
        }

        private static func state(of entry: String, in report: TunnelStatus) -> State {
            if report.forceAllIgnoredExclusions.contains(entry) {
                .notApplied(reason: MacStrings.exclusionReasonForceAll)
            } else if report.unsupportedExclusionPorts.contains(entry) {
                .notApplied(reason: MacStrings.exclusionReasonPortsUnsupported)
            } else if report.unresolvedExclusions.contains(entry) {
                .notApplied(reason: MacStrings.exclusionReasonNotResolved)
            } else if report.unsupportedIPv6ExclusionPorts.contains(entry) {
                .appliedIPv4Only
            } else if let answer = report.resolvedExclusions?.first(where: { $0.name == entry }) {
                .appliedResolved(addresses: answer.addresses, source: answer.source)
            } else {
                .applied
            }
        }
    }
#endif
