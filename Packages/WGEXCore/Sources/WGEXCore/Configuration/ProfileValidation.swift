// SPDX-License-Identifier: MIT
import Foundation

public extension TunnelProfile {
    /// Pure cross-field checks. The transport owner supplies `carrierActive` after selecting a carrier.
    /// Public-key reuse is supplied by the profile registry.
    func validate(carrierActive: Bool = false, publicKeysInUse: Set<PublicKey> = []) -> [ConfigDiagnostic] {
        var validator = ProfileValidator(profile: self, carrierActive: carrierActive, publicKeysInUse: publicKeysInUse)
        return validator.run()
    }

    /// The checks a saved document must pass where a tunnel may still lack an address or a server (DEC-088): `validate()`
    /// without `noAddresses`, `noPeers` and `noAllowedIPs` (the three things `isComplete` asks for). Activation still needs
    /// `validate()` to pass.
    func storageDiagnostics(carrierActive: Bool = false, publicKeysInUse: Set<PublicKey> = []) -> [ConfigDiagnostic] {
        validate(carrierActive: carrierActive, publicKeysInUse: publicKeysInUse)
            .filter { $0.code != .noAddresses && $0.code != .noPeers && $0.code != .noAllowedIPs }
    }

    /// What a valid but unfinished file still needs, as warnings with plain words, for the import review and `wgex import`.
    /// A missing address or server may be stored as a draft (`storageDiagnostics()`) and only blocks activation. A server
    /// without AllowedIPs is storable on every platform; it is only worth a word, because nothing would use it.
    /// `draftsAllowed` is false where the document must be complete to be saved (iOS, tvOS, or replacing a complete tunnel):
    /// there the missing address or server stays an error from `validate()`.
    func unfinishedWarnings(draftsAllowed: Bool) -> [ConfigDiagnostic] {
        var notes: [ConfigDiagnostic] = []
        if draftsAllowed, interface.addresses.isEmpty {
            notes.append(ConfigDiagnostic(severity: .warning, code: .noAddresses, message: ImportMessages.needsAddress))
        }
        if draftsAllowed, peers.isEmpty {
            notes.append(ConfigDiagnostic(severity: .warning, code: .noPeers, message: ImportMessages.needsServer))
        }
        if hasRoutes {
            // The tunnel can run; a peer that routes nothing is only worth a word.
            if peers.contains(where: \.allowedIPs.isEmpty) {
                notes.append(ConfigDiagnostic(severity: .warning, code: .noAllowedIPs, message: ImportMessages.peerRoutesNothing))
            }
        } else if draftsAllowed, !peers.isEmpty {
            notes.append(ConfigDiagnostic(severity: .warning, code: .noAllowedIPs, message: ImportMessages.needsAllowedIPs))
        }
        return notes
    }

    /// Whether a search domain is one `validate()` refuses as `invalidDNS`.
    var hasInvalidSearchDomain: Bool {
        interface.searchDomains.contains { !PublicFieldSafety.isSearchDomain($0) }
    }

    /// Whether Split DNS has no domain, or one `validate()` refuses as `invalidDNS`.
    var hasInvalidSplitDNS: Bool {
        guard case let .split(domains) = protection.dnsPolicy else { return false }
        return domains.isEmpty || domains.contains { !PublicFieldSafety.isSearchDomain($0) }
    }

    /// The errors `validate()` raises for one split DNS domain, so an editor can name the wrong entry without checking the
    /// whole tunnel once for each.
    static func splitDomainErrors(_ domain: String) -> Set<ConfigDiagnostic.Code> {
        var codes: Set<ConfigDiagnostic.Code> = []
        if PublicFieldSafety.containsKey(domain.utf8) { codes.insert(.invalidKey) }
        if !PublicFieldSafety.isSearchDomain(domain) { codes.insert(.invalidDNS) }
        if ProfileValidator.hasControl(domain) { codes.insert(.controlCharacter) }
        return codes
    }

    /// Whether at least one peer has an `AllowedIPs` range, so something would be sent through the tunnel.
    var hasRoutes: Bool {
        peers.contains { !$0.allowedIPs.isEmpty }
    }

    /// The one completeness rule: at least one address, and a peer with at least one `AllowedIPs` range. Anything less cannot
    /// run: it is not activated, armed, started at boot, registered with the daemon or counted as migrated. Every activation path
    /// asks this.
    var isComplete: Bool {
        !interface.addresses.isEmpty && hasRoutes
    }
}

private struct ProfileValidator {
    let profile: TunnelProfile
    let carrierActive: Bool
    let publicKeysInUse: Set<PublicKey>
    private var diagnostics: [ConfigDiagnostic] = []
    private let routes: [IPAddressRange]

    init(profile: TunnelProfile, carrierActive: Bool, publicKeysInUse: Set<PublicKey>) {
        self.profile = profile; self.carrierActive = carrierActive; self.publicKeysInUse = publicKeysInUse
        routes = profile.peers.flatMap(\.allowedIPs)
    }

    mutating func run() -> [ConfigDiagnostic] {
        checkPublicFields(); checkLimits(); checkInterface(); checkPeers(); checkDNS(); checkTransport(); checkOnDemand(); checkExclusions()
        return diagnostics
    }

    private mutating func issue(_ code: ConfigDiagnostic.Code, _ severity: ConfigDiagnostic.Severity = .error, message: String? = nil) {
        diagnostics.append(ConfigDiagnostic(severity: severity, code: code, message: message))
    }

    private mutating func checkPublicFields() {
        var fields = [profile.name] + profile.interface.searchDomains + profile.interface.dns.map(\.stringRepresentation)
        fields += profile.peers.compactMap { $0.endpoint?.host }
        if case let .split(domains) = profile.protection.dnsPolicy {
            fields += domains
        }
        fields += profile.onDemand.namedSSIDs
        fields += profile.exclusions.hostNames
        if fields.contains(where: { PublicFieldSafety.containsKey($0.utf8) }) {
            issue(.invalidKey, message: UserStrings.secretInPublicField)
        }
    }

    private mutating func checkLimits() {
        if profile.name.count > 128 {
            issue(.limitExceeded, message: UserStrings.nameTooLong)
        } else if profile.name.isEmpty {
            issue(.limitExceeded)
        }
        if Self.hasControl(profile.name) {
            issue(.controlCharacter)
        }
        if profile.hooks.contains(where: \.hasUnsafeCharacters) {
            issue(.controlCharacter)
        }
        if profile.schemaVersion != TunnelProfile.currentSchemaVersion {
            issue(.unknownKey, message: UserStrings.unsupportedSchema)
        }
        if profile.interface.addresses.isEmpty {
            issue(.noAddresses)
        }
        if profile.peers.isEmpty {
            issue(.noPeers)
        } else if !profile.hasRoutes {
            issue(.noAllowedIPs)
        }
        if profile.peers.count > 1024 || profile.interface.dns.count + profile.interface.searchDomains.count > 64 || routes.count > 4096 {
            issue(.limitExceeded)
        }
    }

    private mutating func checkInterface() {
        if let port = profile.interface.listenPort, port == 0 {
            issue(.invalidPort)
        }
        let hasIPv6Address = profile.interface.addresses.contains(where: \.isIPv6)
        // An MTU never blocks a tunnel: it is applied as written (and called unusual), or replaced by the nearest value the tunnel can use.
        if let mtu = profile.interface.mtu,
           let note = TunnelMTU.warning(TunnelMTU.resolve(written: UInt(mtu), hasIPv6Address: hasIPv6Address))
        {
            diagnostics.append(note)
        }
        // Owner decision 6a: no question. A full IPv4-only tunnel blocks IPv6 outside it unless the person allows it, and the
        // block says so whatever decided it: a stored block also holds on a split tunnel, such as one narrowed after import.
        if profile.routesIPv6DefaultIntoTunnel {
            issue(
                .ipv6BlockedIPv4Only, .warning,
                message: profile.isIPv4OnlyFullTunnel ? UserStrings.ipv6BlockedIPv4Only : UserStrings.ipv6BlockedByPolicy,
            )
        }
        if publicKeysInUse.contains(profile.interface.publicKey) {
            issue(.keyInUseElsewhere, .warning)
        }
    }

    private mutating func checkPeers() {
        if Set(profile.peers.map(\.publicKey)).count != profile.peers.count {
            issue(.duplicatePeer)
        }
        if carrierActive, profile.peers.count != 1 {
            issue(.carrierRequiresSinglePeer)
        }
        if carrierActive,
           profile.peers.contains(where: { ($0.persistentKeepalive ?? 0) > 25 })
        {
            issue(.keepaliveClampedByCarrier, .warning)
        }
        for peer in profile.peers {
            if let endpoint = peer.endpoint {
                do { try endpoint.validate() }
                catch { issue(error == .invalidPort ? .invalidPort : .invalidEndpoint) }
            }
            if peer.hasPresharedKey != (profile.secrets.presharedKeys[peer.publicKey] != nil) {
                issue(.invalidKey)
            }
        }
    }

    private mutating func checkDNS() {
        if profile.interface.dns.contains(where: { server in !routes.contains { $0.contains(server.address) } }) {
            issue(
                .dnsOutsideAllowedIPs,
                .warning,
            )
        }
        if profile.protection.dnsPolicy == .systemDefault {
            issue(.dnsOutsideAllowedIPs, .warning, message: UserStrings.systemDNSWarning)
        }
        if profile.hasInvalidSearchDomain {
            issue(.invalidDNS)
        }
        if profile.interface.searchDomains.contains(where: Self.hasControl) {
            issue(.controlCharacter)
        }
        if profile.hasInvalidSplitDNS {
            issue(.invalidDNS)
        }
        if case let .split(domains) = profile.protection.dnsPolicy, domains.contains(where: Self.hasControl) {
            issue(.controlCharacter)
        }
    }

    private mutating func checkTransport() {
        let ids = Set(profile.transport.candidates.map(\.id))
        var invalid = profile.transport.candidates.isEmpty || ids.count != profile.transport.candidates.count
        switch profile.transport.selection {
        case let .manual(id): invalid = invalid || !ids.contains(id)
        case let .automatic(policy):
            invalid = invalid || policy.unhealthyWindows < 1 || policy.recoveryWindow <= .zero || policy.failedEpisodeBackoff < .zero ||
                policy.automaticFailback || Set(policy.order).count != policy.order.count || Set(policy.order) != ids
        }
        if invalid {
            issue(.invalidEndpoint, message: UserStrings.invalidTransport)
        }
    }

    /// ADR-030: an include or exclude list holds 1 to 64 distinct SSIDs of 1 to 32 UTF-8 bytes without control characters.
    private mutating func checkOnDemand() {
        guard case let .interfaces(interfaces) = profile.onDemand, let match = interfaces.ssidMatch,
              match != .anySSID else { return }
        let ssids = match.ssids
        if !(1 ... 64).contains(ssids.count) || ssids.contains(where: { !(1 ... 32).contains($0.utf8.count) }) {
            issue(.limitExceeded)
        }
        if ssids.contains(where: Self.hasControl) {
            issue(.controlCharacter)
        }
        if Set(ssids).count != ssids.count {
            issue(.duplicateKey)
        }
    }

    /// DEC-087: at most 64 entries; no default route; valid host names; nothing that would carry the tunnel's own
    /// addresses, DNS servers or endpoints outside it; and a carved route plan within the 4096-route limit.
    private mutating func checkExclusions() {
        let exclusions = profile.exclusions
        guard !exclusions.isEmpty else { return }
        if exclusions.count > TunnelExclusions.maximumEntries {
            issue(.limitExceeded, message: UserStrings.exclusionLimit)
        }
        if Set(exclusions.ranges.map(\.network)).count != exclusions.ranges.count || Set(exclusions.hostNames).count != exclusions
            .hostNames.count || Set(exclusions.ports).count != exclusions.ports.count
        {
            issue(.duplicateKey)
        }
        checkExclusionPorts(exclusions.ports)
        // NE ignores excluded routes under includeAllNetworks; a warning, never an error, and the setting stays.
        // The kill switch turns Force all traffic on only where NetworkExtension applies it (iOS, iPadOS, tvOS). On the Mac it is
        // a packet-filter rule that carves exclusions fine, so only the explicitly stored flag warns there.
        #if os(macOS)
            let forceAllTraffic = profile.protection.ios.includeAllNetworks
        #else
            let forceAllTraffic = profile.protection.effectiveIOS.includeAllNetworks
        #endif
        if forceAllTraffic, !exclusions.ranges.isEmpty || !exclusions.hostNames.isEmpty {
            issue(.unsupportedSetting, .warning, message: UserStrings.exclusionsForceAllTrafficWarning)
        }
        if exclusions.ranges.contains(where: { $0.prefixLength == 0 }) {
            issue(.invalidCIDR, message: UserStrings.exclusionDefaultRoute)
        }
        if exclusions.hostNames.contains(where: { name in
            name.utf8.count > TunnelExclusions.maximumHostNameLength || Self.hasControl(name) ||
                (try? TunnelExclusions.entry(name)) != .hostName(name)
        }) {
            issue(.invalidEndpoint, message: UserStrings.exclusionHostName)
        }
        let ranges = exclusions.ranges.filter { $0.prefixLength > 0 }
        var own = profile.interface.addresses.map(\.network) + profile.interface.dns.map(\.address)
        own += profile.peers.compactMap { peer in peer.endpoint.flatMap { try? IPAddressRange($0.host) } }
        // An exclusion's name is stored without the trailing dot an endpoint may keep.
        let endpointNames = Set(profile.peers.compactMap { peer in
            peer.endpoint.map { endpoint -> String in
                let host = endpoint.host.lowercased()
                return host.hasSuffix(".") ? String(host.dropLast()) : host
            }
        })
        if own.contains(where: { address in ranges.contains { $0.overlaps(address) } }) ||
            exclusions.hostNames.contains(where: endpointNames.contains)
        {
            issue(.invalidCIDR, message: UserStrings.exclusionOverlapsTunnel)
        }
        // The Mac plan also carries ::/0 for blockOutside without IPv6 routes (TunnelController.routes).
        let planned = profile.routesIPv6DefaultIntoTunnel ? routes + [.allIPv6] : routes
        // Table = off installs no route, so there is nothing to count against the limit.
        if !profile.interface.installsNoRoutes, TunnelExclusions.carve(planned, excluding: ranges).count > 4096 {
            issue(.limitExceeded, message: UserStrings.exclusionLimit)
        }
    }

    /// DEC-126: at most 16 port entries; the engine's listen port is never excluded (its traffic belongs to the tunnel).
    private mutating func checkExclusionPorts(_ ports: [PortExclusion]) {
        if ports.count > TunnelExclusions.maximumPortEntries {
            issue(.limitExceeded, message: UserStrings.exclusionPortLimit)
        }
        if ports.contains(where: \.touchesEphemeralRange) {
            issue(.exclusionPortEphemeral, message: UserStrings.exclusionPortEphemeral)
        }
        if let listen = profile.interface.listenPort, ports.contains(where: { $0.contains(listen) }) {
            issue(.invalidPort, message: UserStrings.exclusionPortListen)
        }
    }

    fileprivate static func hasControl(_ text: String) -> Bool {
        text.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) }
    }
}
