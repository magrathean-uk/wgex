// SPDX-License-Identifier: MIT

// No platform guard: the Mac tunnel page and the iPhone and iPad tunnel page build the same rows (SPEC 5.2, 10).
import Foundation
import WGEXCore

/// Where a row with a disclosure leads.
public nonisolated enum TunnelPageLink: Equatable, Sendable {
    case routes, protectionPage, onDemand, startup, exclusions
}

/// One row of a tunnel page group.
public nonisolated struct TunnelPageRow: Equatable, Identifiable, Sendable {
    /// Stable key, also the accessibility item.
    public let id: String
    public let label: String
    /// What the row shows; keys are shortened.
    public let value: String
    /// What Copy puts on the pasteboard; always the full value.
    public let copyValue: String
    public var link: TunnelPageLink?
    public var monospaced = false
    /// Every entry of a summarised list, in full and with prefixes, for expanded detail; empty when the value is one item.
    public let entries: [String]

    /// Past this many characters a value may not fit on one line and offers full inspection.
    public static let inspectionLength = 28

    package init(
        _ id: String, _ label: String, _ value: String, copy: String? = nil, link: TunnelPageLink? = nil, monospaced: Bool = false,
        entries: [String] = [],
    ) {
        self.id = id; self.label = label; self.value = value; copyValue = copy ?? value
        self.link = link; self.monospaced = monospaced; self.entries = entries
    }

    /// The shown value stands for a longer one (a shortened key, a counted list, a list cut to its first entries).
    public var isAbbreviated: Bool {
        value != copyValue
    }

    /// The row offers its full value: abbreviated, or long enough to need a second look. Masked fields are never rows.
    public var isInspectable: Bool {
        isAbbreviated || value.count > Self.inspectionLength
    }

    /// The complete value, one entry per line, for the expanded view and the help text.
    public var inspection: [String] {
        entries.isEmpty ? [copyValue] : entries
    }

    /// "Copy full value" when the copy is more than what shows, so the action says what it puts on the pasteboard.
    public var copyActionTitle: String {
        isAbbreviated ? PhaseStrings.copyFullValue : PhaseStrings.copy
    }
}

/// One titled group of a tunnel page.
public nonisolated struct TunnelPageGroup: Equatable, Identifiable, Sendable {
    public let id: String
    public let title: String
    public let rows: [TunnelPageRow]
    /// A warning line under the rows: the excluded host names the running tunnel could not look up (DEC-087).
    public var note: String?

    package init(id: String, title: String, rows: [TunnelPageRow], note: String? = nil) {
        self.id = id; self.title = title; self.rows = rows; self.note = note
    }
}

/// Saved and live rows shared by every tunnel page. Saved rows always show; a missing live value says "Unavailable".
package nonisolated enum TunnelPageRows {
    /// "45 s", "12 min", "3 h 12 min", "2 d 4 h".
    package static func connectedDuration(_ start: Date, now: Date) -> String {
        let seconds = max(0, Int(now.timeIntervalSince(start)))
        switch seconds {
        case ..<60: return MacStrings.s(String(seconds))
        case ..<3600: return MacStrings.min(String(seconds / 60))
        case ..<86400: return MacStrings.hoursAndMinutes(String(seconds / 3600), String(seconds % 3600 / 60))
        default: return MacStrings.daysAndHours(String(seconds / 86400), String(seconds % 86400 / 3600))
        }
    }

    /// "18 seconds ago", "1 minute ago", "2 hours ago".
    package static func longAgo(_ date: Date, now: Date) -> String {
        let seconds = max(0, Int(now.timeIntervalSince(date)))
        let text = switch seconds {
        case ..<60: seconds == 1 ? MacStrings.text1Second : MacStrings.seconds(String(seconds))
        case ..<3600: seconds / 60 == 1 ? MacStrings.text1Minute : MacStrings.minutes(String(seconds / 60))
        case ..<86400: MacStrings.hours(seconds / 3600)
        default: MacStrings.days(seconds / 86400)
        }
        return text + MacStrings.ago
    }

    /// "18 s ago"; "No handshake yet" for a sample that lists none; "Unavailable" without a sample. Ages use the same
    /// compact units as every other age on screen (#44).
    package static func handshakeRow(_ sample: TunnelStatistics?, now: Date) -> TunnelPageRow {
        let value: String = if let handshake = MacLiveTunnelValues.handshake(sample) {
            UIFormat.ago(handshake, now: now)
        } else if sample != nil {
            noHandshake
        } else {
            MacStrings.unavailable
        }
        return TunnelPageRow("lastHandshake", MacStrings.lastHandshake, value)
    }

    /// "No handshake yet", capitalised for a row value.
    package static var noHandshake: String {
        MacStrings.noHandshakeYet.prefix(1).uppercased() + MacStrings.noHandshakeYet.dropFirst()
    }

    /// A list row: up to two entries with their prefixes, then "and N more"; Copy and inspection carry every entry.
    package static func listRow(
        _ id: String, _ label: String, _ entries: [String], link: TunnelPageLink? = nil, monospaced: Bool = false,
    ) -> TunnelPageRow {
        let shown = entries.count > 2
            ? PhaseStrings.andMore(entries[0], entries.count - 1)
            : entries.joined(separator: ", ")
        return TunnelPageRow(
            id, label, shown, copy: entries.joined(separator: ", "), link: link, monospaced: monospaced,
            entries: entries.count > 1 ? entries : [],
        )
    }

    package static func uniqueRoutes(_ profile: TunnelProfile) -> [String] {
        var seen = Set<String>()
        return profile.peers.flatMap(\.allowedIPs).map(\.stringRepresentation).filter { seen.insert($0).inserted }
    }

    package static func addresses(_ profile: TunnelProfile, routes: [String]) -> [TunnelPageRow] {
        var rows: [TunnelPageRow] = []
        let addresses = profile.interface.addresses
        // Prefixes stay: "10.8.0.2/24" says which network the tunnel address sits in (#44).
        let v4 = addresses.filter { !$0.isIPv6 }.map(\.stringRepresentation)
        let v6 = addresses.filter(\.isIPv6).map(\.stringRepresentation)
        if !v4.isEmpty {
            rows.append(listRow("tunnelAddress", MacStrings.tunnelAddress, v4))
        }
        if !v6.isEmpty {
            rows.append(listRow("ipv6Address", MacStrings.ipv6Address, v6))
        }
        if !profile.interface.dns.isEmpty {
            rows.append(listRow("dns", MacStrings.dns, profile.interface.dns.map(\.stringRepresentation)))
        }
        if !routes.isEmpty {
            let summary = RouteSummary.text(profile, maxListed: 2)
            rows.append(TunnelPageRow(
                "routes", MacStrings.routes, summary, copy: routes.joined(separator: ", "), link: .routes, entries: routes,
            ))
        }
        return rows
    }

    package static func server(_ peer: PeerConfiguration, index: Int, up: Bool, sample: TunnelStatistics?) -> [TunnelPageRow] {
        var rows: [TunnelPageRow] = []
        if let endpoint = peer.endpoint {
            // The saved host name; the address in use is a separate, observed row.
            rows.append(TunnelPageRow("peer.\(index).name", PhaseStrings.savedName, endpoint.host))
        }
        if up {
            // Observed only: a saved endpoint never fills this row. A sample without the peer's address says so; no sample
            // at all is "Unavailable".
            let inUse = MacLiveTunnelValues.endpointInUse(peer, sample: sample)
                ?? (sample == nil ? MacStrings.unavailable : PhaseStrings.notObservedYet)
            rows.append(TunnelPageRow("peer.\(index).address", PhaseStrings.addressInUse, inUse))
        }
        rows.append(keyRow("peer.\(index).publicKey", MacStrings.publicKey, peer.publicKey))
        if let keepalive = peer.persistentKeepalive, keepalive > 0 {
            rows.append(TunnelPageRow("peer.\(index).keepalive", MacStrings.keepalive, MacStrings.keepaliveEvery(Int(keepalive))))
        }
        return rows
    }

    /// "None", or the count leading to the list of exclusions (DEC-087, M08-T03). `shown` is the list for the sheet, annotated
    /// from the daemon's report; Copy carries the plain entries.
    package static func exclusionsRow(_ entries: [String], shown: [String]? = nil) -> TunnelPageRow {
        guard !entries.isEmpty else { return TunnelPageRow("exclusions", MacStrings.exclusions, MacStrings.exclusionsNone) }
        return TunnelPageRow(
            "exclusions", MacStrings.exclusions, MacStrings.exclusionCount(entries.count),
            copy: entries.joined(separator: ", "), link: .exclusions, entries: shown ?? entries,
        )
    }

    /// The exclusions as the running tunnel applies them (#11). With a report from the daemon, an entry it names as ignored,
    /// held to IPv4 or unresolved says so; the draft or saved list never claims more than the report allows. Without a
    /// report (tunnel not running) the entries are plain.
    package static func exclusionEntries(_ entries: [String], report status: TunnelStatus?) -> [String] {
        guard let status else { return entries }
        return entries.map { entry in
            if status.forceAllIgnoredExclusions.contains(entry) || status.unsupportedExclusionPorts.contains(entry) {
                MacStrings.exclusionEntry(entry, MacStrings.exclusionNotApplied)
            } else if status.unsupportedIPv6ExclusionPorts.contains(entry) {
                MacStrings.exclusionEntry(entry, MacStrings.exclusionIPv4Only)
            } else if status.unresolvedExclusions.contains(entry) {
                MacStrings.exclusionEntry(entry, MacStrings.exclusionNotResolved)
            } else if let answer = status.resolvedExclusions?.first(where: { $0.name == entry }) {
                MacStrings.exclusionEntry(entry, MacStrings.exclusionResolved(answer.addresses, answer.source))
            } else {
                entry
            }
        }
    }

    /// Warning lines under the Exclusions row while the tunnel is up, all from the daemon's report: routes left out because
    /// the Mac's own network uses the same range, exclusions not applied under Force all traffic, port exclusions this backend
    /// ignores, port exclusions held to IPv4 and host names that did not resolve (DEC-087, DEC-127, DEC-189). `profile` is the
    /// tunnel that is up: its DNS servers and addresses decide what a left-out route means and what can be done about it.
    package static func exclusionNotes(_ status: TunnelStatus, profile: TunnelProfile? = nil) -> [String] {
        var notes: [String] = []
        if !status.localNetworkOverlaps.isEmpty {
            notes.append(localNetworkNote(status.localNetworkOverlaps, profile: profile))
        }
        if !status.forceAllIgnoredExclusions.isEmpty {
            notes.append(UserStrings.exclusionsForceAllTraffic)
        }
        if !status.unsupportedExclusionPorts.isEmpty {
            notes.append(UserStrings.exclusionPortsUnsupported(status.unsupportedExclusionPorts))
        }
        if !status.unsupportedIPv6ExclusionPorts.isEmpty {
            notes.append(MacStrings.exclusionPortsIPv6Held(status.unsupportedIPv6ExclusionPorts))
        }
        if !status.unresolvedExclusions.isEmpty {
            notes.append(UserStrings.exclusionUnresolved(status.unresolvedExclusions))
        }
        return notes
    }

    /// An exclusion may not hold the tunnel's own addresses, DNS servers or server (`ProfileValidation`), so it is not advised
    /// for a range that does.
    private static func localNetworkNote(_ overlaps: [String], profile: TunnelProfile?) -> String {
        guard let profile else { return MacStrings.localNetworkOverlap(overlaps) }
        let ranges = overlaps.compactMap { try? IPAddressRange($0) }
        let servers = profile.interface.dns.map(\.address)
        let endpoints = profile.peers.compactMap { peer in peer.endpoint.flatMap { try? IPAddressRange($0.host) } }
        let own = profile.interface.addresses.map(\.network) + servers + endpoints
        return MacStrings.localNetworkOverlap(
            overlaps,
            losesDNS: profile.protection.dnsPolicy != .systemDefault && !servers.isEmpty
                && servers.allSatisfy { server in ranges.contains { $0.contains(server) } },
            excludable: !own.contains { address in ranges.contains { $0.overlaps(address) } },
        )
    }

    /// The note for a running Table = off tunnel that has no kill switch: the daemon installs no route, so only the packet
    /// filter's blocks apply and the status does not claim protection. With the kill switch on, `block all` covers it.
    package static func routeNotes(_ profile: TunnelProfile) -> [String] {
        profile.interface.installsNoRoutes && !profile.protection.killSwitchInForce ? [MacStrings.routesNotManaged] : []
    }

    package static func keyRow(_ id: String, _ label: String, _ key: PublicKey) -> TunnelPageRow {
        let text = key.base64
        return TunnelPageRow(id, label, shortKey(text), copy: text, monospaced: true, entries: [text])
    }

    /// "b5XqT0…F2s=": keys are shortened on screen and copied in full (SPEC 5.2).
    package static func shortKey(_ text: String) -> String {
        text.count > 12 ? "\(text.prefix(6))…\(text.suffix(4))" : text
    }
}
