// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// M08-T03 seam: tunnel exclusions (DEC-087) on the Mac tunnel page and in the Edit sheet.
public nonisolated extension MacStrings {
    /// Tunnel page row label and Edit sheet section title.
    static let exclusions = "Exclusions"
    /// Tunnel page value when the tunnel has no exclusions.
    static let exclusionsNone = "None"
    /// The one-line note under the Edit sheet's Exclusions section.
    static let exclusionsNote = "Traffic to these addresses and names skips the tunnel and the kill switch."
    /// Placeholder of the field that adds an exclusion.
    static let exclusionPlaceholder = "Address, range or host name"
    /// Button that adds the typed exclusion.
    static let addExclusion = "Add"
    /// Button that removes one exclusion.
    static let removeExclusion = "Remove"
    /// Inline problem when the typed entry is already in the list.
    static let exclusionAlreadyListed = "This exclusion is already in the list."

    /// Tunnel page value: the number of exclusions.
    static func exclusionCount(_ count: Int) -> String {
        count == 1 ? "1 exclusion" : "\(count) exclusions"
    }

    /// Accessibility label of one exclusion's Remove button.
    static func removeExclusionNamed(_ entry: String) -> String {
        "Remove \(entry)"
    }

    /// Warning line on the tunnel page for host names the last resolution could not look up (the core's words).
    static func exclusionsUnresolved(_ names: [String]) -> String {
        UserStrings.exclusionUnresolved(names)
    }

    /// Under a host-name exclusion in the Edit sheet when the tunnel sets no DNS server.
    static let exclusionNameOnLocalNetwork =
        "This tunnel sets no DNS server, so the network you are on decides which addresses this name stands for."
    /// What an applied host name became, on the tunnel page: "203.0.113.5 (looked up through the tunnel)".
    static let exclusionViaTunnel = "looked up through the tunnel"
    static let exclusionViaNetwork = "looked up on the local network"

    static func exclusionResolved(_ addresses: [String], _ source: ExclusionResolution.Source) -> String {
        "\(addresses.joined(separator: ", ")) (\(source == .tunnel ? exclusionViaTunnel : exclusionViaNetwork))"
    }

    /// Warning line for port exclusions whose IPv6 traffic the Mac daemon keeps in the tunnel (IPv6 port exclusion is not
    /// supported yet); their IPv4 traffic is excluded.
    static func exclusionPortsIPv6Held(_ ports: [String]) -> String {
        "Port exclusions \(ports.joined(separator: ", ")) apply to IPv4 only. Their IPv6 traffic stays in the tunnel."
    }

    /// Suffixes on an exclusion the running tunnel does not apply as listed, from the daemon's report.
    static let exclusionNotApplied = "not applied"
    static let exclusionIPv4Only = "IPv4 only"
    static let exclusionNotResolved = "not resolved, stays in the tunnel"

    /// "443/tcp (IPv4 only)".
    static func exclusionEntry(_ entry: String, _ suffix: String) -> String {
        "\(entry) (\(suffix))"
    }
}
