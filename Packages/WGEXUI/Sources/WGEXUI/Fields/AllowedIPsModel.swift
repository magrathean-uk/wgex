// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// Editable AllowedIPs list with the "All traffic" and "Exclude private
/// networks" helpers.
public nonisolated struct AllowedIPsModel: Sendable, Hashable {
    /// One editable entry.
    public struct Entry: Sendable, Hashable, Identifiable {
        /// Stable identity within the model.
        public let id: Int
        /// Text as typed.
        public var text: String
    }

    /// Entries in order.
    public var entries: [Entry]
    private var nextID: Int
    /// Host routes the DNS helper added itself: each entry and the text it wrote there. Changed text is the person's own.
    private var helperRoutes: [Int: String] = [:]

    /// Creates a model from texts.
    public init(_ texts: [String] = []) {
        entries = texts.enumerated().map { Entry(id: $0.offset, text: $0.element) }
        nextID = texts.count
    }

    /// Creates a model from a comma-separated list.
    public init(text: String) {
        self.init(text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty })
    }

    /// The list after its text was edited as a whole. An entry the DNS helper added stays its own while its text is unchanged.
    public func edited(as text: String) -> AllowedIPsModel {
        var result = AllowedIPsModel(text: text)
        let added = Set(entries.filter { helperRoutes[$0.id] == $0.text }.map(\.text))
        for entry in result.entries where added.contains(entry.text) {
            result.helperRoutes[entry.id] = entry.text
        }
        return result
    }

    /// Entry texts.
    public var texts: [String] {
        entries.map(\.text)
    }

    /// Comma-separated list, as in a configuration file.
    public var text: String {
        texts.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }.joined(separator: ", ")
    }

    /// Validation per entry.
    public var validations: [FieldValidation] {
        entries.map { Self.validate($0.text) }
    }

    /// Valid entries as blocks.
    public var blocks: [CIDRBlock] {
        entries.compactMap { try? CIDRBlock(parsing: $0.text) }
    }

    /// At least one entry, and every entry valid: a blank one blocks Save too.
    public var isValid: Bool {
        !entries.isEmpty && validations.allSatisfy { $0 == .valid }
    }

    /// Whether an address shows its own message under its field, so that the form need not repeat it.
    public var namesItsProblem: Bool {
        validations.contains { $0.message != nil }
    }

    /// State of the "Exclude private networks" control for a peer (DEC-020).
    public enum PrivateNetworkExclusion: Sendable, Hashable {
        /// The IPv4 entries cover all of IPv4.
        case off
        /// The IPv4 entries cover every public IPv4 address the exclusion keeps, but not all of IPv4.
        case on
        /// Anything else, including a peer with no IPv4 entry: there is no control.
        case unavailable
    }

    /// Whether the list routes every IPv4 and IPv6 address, compared as address sets.
    public var routesAllTraffic: Bool {
        privateNetworkExclusion(dnsServers: []) == .off && coversAllIPv6
    }

    /// Whether the list is in the excluded-private state, with no DNS servers to ignore.
    public var excludesPrivateNetworks: Bool {
        privateNetworkExclusion(dnsServers: []) == .on
    }

    /// The one DEC-020 predicate behind the control, the summary and the DNS-edit path. It compares
    /// the valid IPv4 entries as address sets, ignoring the exact /32 host routes of `dnsServers`.
    /// IPv6 entries never affect it.
    public func privateNetworkExclusion(dnsServers: [String]) -> PrivateNetworkExclusion {
        let hostRoutes = Set(Self.dnsHostRoutes(dnsServers))
        let ipv4 = CIDRBlock.merged(blocks.filter { !$0.isIPv6 && !hostRoutes.contains($0) })
        if Self.covers(ipv4, [.allIPv4]) {
            return .off
        }
        return Self.covers(ipv4, Self.publicIPv4) ? .on : .unavailable
    }

    /// One-line description of the list.
    public var summary: String {
        summaryText(dnsServers: [])
    }

    /// One-line description of the list, read through ``privateNetworkExclusion(dnsServers:)``
    /// so the DNS host routes for `dnsServers` do not change it.
    ///
    /// `ipv6Blocked` is the profile's effective IPv6 policy (IPv6 outside the tunnel is blocked), which lets a full IPv4 list say
    /// "All traffic"; `installsNoRoutes` is Table = off; with `hasExclusions` the list never reads as carrying everything. All
    /// three come from the profile; the default is the claim-nothing-more reading.
    public func summaryText(
        dnsServers: [String], ipv6Blocked: Bool = false, installsNoRoutes: Bool = false, hasExclusions: Bool = false,
    ) -> String {
        if installsNoRoutes { return MacStrings.noRoutesInstalled }
        switch privateNetworkExclusion(dnsServers: dnsServers) {
        case .off where coversAllIPv6 || ipv6Blocked:
            return hasExclusions ? MacStrings.exceptExclusions(MacStrings.allTraffic) : MacStrings.allTraffic
        case .on:
            let traffic = coversAllIPv6 ? MacStrings.allTrafficExceptPrivateNetworks : MacStrings.allIPv4TrafficExceptPrivate
            return hasExclusions ? MacStrings.andExclusions(traffic) : traffic
        default:
            let networks = Set(blocks.map(\.network))
            return networks.count == 1 ? MacStrings.singleRange : MacStrings.ranges(String(networks.count))
        }
    }

    /// Validates one entry.
    public static func validate(_ text: String) -> FieldValidation {
        do {
            _ = try CIDRBlock(parsing: text)
            return .valid
        } catch .empty {
            return .empty
        } catch {
            return .invalid(error.message)
        }
    }

    /// Appends an entry.
    public mutating func add(_ text: String = "") {
        entries.append(Entry(id: nextID, text: text))
        nextID += 1
    }

    /// Removes the entry with `id`.
    public mutating func remove(id: Int) {
        entries.removeAll { $0.id == id }
    }

    /// Replaces the list with `0.0.0.0/0, ::/0`.
    public mutating func setAllTraffic() {
        replace(with: [CIDRBlock.allIPv4.description, CIDRBlock.allIPv6.description])
    }

    /// Turns the "Exclude private networks" control on or off (DEC-020); nothing happens when
    /// the control is unavailable or already in that state. On replaces the IPv4 entries with the
    /// public set and appends each DNS server as a /32 or /128, skipping only exact duplicates: the
    /// daemon routes AllowedIPs only and installs a full route as two /1 halves that lose to a more
    /// specific route on the physical network, so a broader entry is not enough. Off restores
    /// `0.0.0.0/0`. Both keep every IPv6 entry and every entry that does not parse, with its identity.
    public mutating func setPrivateNetworksExcluded(_ isOn: Bool, dnsServers: [String] = []) {
        let state = privateNetworkExclusion(dnsServers: dnsServers)
        guard state != .unavailable, (state == .on) != isOn else { return }
        let kept = entries.filter { entry in (try? CIDRBlock(parsing: entry.text)).map(\.isIPv6) ?? true }
        let ipv4 = isOn ? Self.publicIPv4 : [.allIPv4]
        entries = []
        for block in ipv4 {
            add(block.description)
        }
        entries += kept
        if isOn {
            appendMissing(Self.dnsHostRoutes(dnsServers))
        }
    }

    /// Turns the "Exclude private networks" control on; see ``setPrivateNetworksExcluded(_:dnsServers:)``.
    public mutating func excludePrivateNetworks(dnsServers: [String] = []) {
        setPrivateNetworksExcluded(true, dnsServers: dnsServers)
    }

    /// Follows a DNS change from `old` to `new` (the state is judged with the servers of `old`, whose
    /// host routes the list holds). While the control is on or off, it removes every exact /32 or
    /// /128 entry equal to a server that left, whoever typed it, so an off, edit, on sequence leaves
    /// no stale route; only while on does it append the missing host route of every current server.
    /// Removal cannot change the state, which ignores those routes. With no control nothing changes.
    /// Surviving entries keep their identity.
    ///
    /// `settled` narrows the removal while a server is being typed: an entry goes only when it is the host route of one of those
    /// servers or the helper added it. Nil takes every server of `old` as settled.
    public mutating func reconcileDNSHostRoutes(from old: [String], to new: [String], settled: [String]? = nil) {
        // An entry that was changed or removed is no longer the helper's, even if it reads the same again later.
        helperRoutes = entries.reduce(into: [:]) { kept, entry in
            if helperRoutes[entry.id] == entry.text { kept[entry.id] = entry.text }
        }
        let state = privateNetworkExclusion(dnsServers: old)
        guard state != .unavailable else { return }
        let current = Self.dnsHostRoutes(new)
        let departed = Set(Self.dnsHostRoutes(old)).subtracting(current)
        let owned = Set(Self.dnsHostRoutes(settled ?? old)), added = helperRoutes
        entries.removeAll { entry in
            guard let block = try? CIDRBlock(parsing: entry.text), departed.contains(block) else { return false }
            return owned.contains(block) || added[entry.id] != nil
        }
        if state == .on {
            appendMissing(current)
        }
    }

    /// The public IPv4 blocks left once the private ranges are subtracted from 0.0.0.0/0.
    private static let publicIPv4 = CIDRBlock.subtracting([.allIPv4], excluding: CIDRBlock.privateIPv4)

    private var coversAllIPv6: Bool {
        Self.covers(CIDRBlock.merged(blocks.filter(\.isIPv6)), [.allIPv6])
    }

    /// Whether `union`, a merged list, contains every address of `target`: adding them then changes nothing. Cheaper than
    /// building the uncovered ranges.
    private static func covers(_ union: [CIDRBlock], _ target: [CIDRBlock]) -> Bool {
        CIDRBlock.merged(union + target) == union
    }

    /// Each distinct DNS server literal as its host route; text that is not an address is skipped.
    private static func dnsHostRoutes(_ servers: [String]) -> [CIDRBlock] {
        var seen = Set<CIDRBlock>()
        return servers.compactMap { try? DNSServer($0.trimmingCharacters(in: .whitespaces)).address }.filter { seen.insert($0).inserted }
    }

    /// Appends each route that is not already an exact entry.
    private mutating func appendMissing(_ routes: [CIDRBlock]) {
        guard !routes.isEmpty else { return }
        var present = Set(blocks)
        for route in routes where present.insert(route).inserted {
            helperRoutes[nextID] = route.description
            add(route.description)
        }
    }

    private mutating func replace(with texts: [String]) {
        entries = []
        for text in texts {
            add(text)
        }
    }
}
