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
    /// Under that note in both editors: who sees an excluded host name, and whose answer is used.
    static let exclusionNamesNote = "Host names are looked up on the network you are on, not through the tunnel. That network sees the names, and its answers decide which addresses skip the tunnel."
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

    /// Routes of a tunnel with exclusions: "All traffic except exclusions".
    static func exceptExclusions(_ traffic: String) -> String {
        "\(traffic) except exclusions"
    }

    /// The same for a list that names an exception already: "All traffic except private networks and exclusions".
    static func andExclusions(_ traffic: String) -> String {
        "\(traffic) and exclusions"
    }

    /// Accessibility label of one exclusion's Remove button.
    static func removeExclusionNamed(_ entry: String) -> String {
        "Remove \(entry)"
    }

    /// Warning line on the tunnel page for host names the last resolution could not look up (the core's words).
    static func exclusionsUnresolved(_ names: [String]) -> String {
        UserStrings.exclusionUnresolved(names)
    }

    /// Warning line for port exclusions whose IPv6 traffic the Mac daemon keeps in the tunnel (IPv6 port exclusion is not
    /// supported yet); their IPv4 traffic is excluded.
    static func exclusionPortsIPv6Held(_ ports: [String]) -> String {
        "Port exclusions \(ports.joined(separator: ", ")) apply to IPv4 only. Their IPv6 traffic stays in the tunnel."
    }

    /// Warning line for tunnel routes the Mac leaves out because the network it is on uses the same range. `losesDNS`: every
    /// DNS server of the tunnel is in one of them. `excludable`: the service would take the ranges as exclusions.
    static func localNetworkOverlap(_ ranges: [String], losesDNS: Bool = false, excludable: Bool = true) -> String {
        let dns = losesDNS ? "The tunnel's DNS server is one of them, so names cannot be looked up through it. " : ""
        let advice = excludable
            ? "To reach them on this network, add the range to the exclusions." : "Use a network with another range to reach them."
        return "The network this Mac is on also uses \(ranges.joined(separator: ", ")). "
            + "WGEX left \(ranges.count == 1 ? "that route" : "those routes") out: "
            + "while the tunnel is up those addresses cannot be reached, neither through the tunnel nor on this network. "
            + dns + advice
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
