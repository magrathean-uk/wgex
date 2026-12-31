// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// What the Allowed IPs rows and the Mac exclusion notes take from the tunnel as a whole.
package nonisolated struct EditorRouteInputs: Equatable {
    package let dnsServers: [String]
    package let ipv6Blocked: Bool
    package let installsNoRoutes: Bool
    package let hasExclusions: Bool
    /// The tunnel has DNS servers and carries none of them.
    package let dnsOutsideTunnel: Bool
}

package extension ProfileEditorModel {
    /// Worked out once per draft revision and shared by every row.
    var routeInputs: EditorRouteInputs {
        let revision = validationRevision
        if let cachedRouteInputs, cachedRouteInputs.revision == revision {
            return cachedRouteInputs.inputs
        }
        routeInputBuilds += 1
        let profile = candidateProfile
        let ipv6Blocked = profile.effectiveIPv6Policy == .blockOutside
        let carried = profile.interface.addresses + profile.peers.flatMap(\.allowedIPs)
        let servers = profile.interface.dns
        let inputs = EditorRouteInputs(
            dnsServers: Self.parts(draft.dns), ipv6Blocked: ipv6Blocked, installsNoRoutes: profile.interface.installsNoRoutes,
            hasExclusions: !profile.exclusions.isEmpty,
            dnsOutsideTunnel: !servers.isEmpty && servers.allSatisfy { server in
                !carried.contains { $0.contains(server.address) } && !(server.address.isIPv6 && ipv6Blocked)
            },
        )
        cachedRouteInputs = (revision, inputs)
        return inputs
    }
}

public extension ProfileEditorModel {
    /// Live core diagnostics plus throwing-initialiser failures for unfinished text.
    var diagnostics: [EditorDiagnostic] {
        let revision = validationRevision
        if let cachedValidation, cachedValidation.revision == revision {
            return cachedValidation.diagnostics
        }
        var result = fieldDiagnostics
        let candidate = candidateProfile
        result += candidate.validate(publicKeysInUse: publicKeysInUse).map { issue in
            EditorDiagnostic(incompleteAllowed ? Self.allowingIncomplete(issue) : issue, fields: fields(for: issue, in: candidate))
        }
        result += hookConversionNotes.map { EditorDiagnostic($0, fields: [.summary]) }
        // What is saved must export as a file that imports again. Only a tunnel near the line bound can fail that.
        let lineLimit = ParseLimits.default.maximumLines
        if candidate.peers.count * 6 + candidate.hooks.count + 16 > lineLimit,
           serialiseWgQuick(candidate).count(where: { $0 == "\n" }) > lineLimit
        {
            result.append(EditorDiagnostic(
                ConfigDiagnostic(severity: .error, code: .limitExceeded, message: UserStrings.exportLineLimit),
                fields: [.summary],
            ))
        }
        // A written MTU the tunnel cannot apply is replaced in the candidate; say so, and never block Save for it.
        if let resolution = TunnelMTU.resolve(text: draft.mtu, hasIPv6Address: candidate.interface.addresses.contains(where: \.isIPv6)),
           resolution.isAdjusted, let note = TunnelMTU.warning(resolution)
        {
            result.append(EditorDiagnostic(note, fields: [.mtu]))
        }
        if incompleteAllowed, !candidate.isComplete,
           candidate.macOptions != MacProfileOptions() || MacOnDemandForm(policy: candidate.onDemand).isEnabled
        {
            result.append(EditorDiagnostic(
                ConfigDiagnostic(severity: .error, code: .unsupportedSetting, message: MacStrings.incompleteTunnelOptions),
                fields: [.onDemand],
            ))
        }
        var seen = Set<EditorDiagnostic>()
        let unique = result.filter { seen.insert($0).inserted }
        cachedValidation = (revision, unique)
        return unique
    }

    /// DEC-088: the draft may be saved without an address or a server. Only a new tunnel or one saved incomplete qualifies;
    /// a saved complete tunnel cannot be saved back to incomplete.
    var incompleteAllowed: Bool {
        allowsIncomplete && !sourceProfile.isComplete
    }

    /// Whether any field holds text the parser refuses (or a key is missing), so the draft cannot be written as a file.
    var hasFieldErrors: Bool {
        !fieldDiagnostics.isEmpty
    }

    func diagnostics(for field: EditorField) -> [ConfigDiagnostic] {
        diagnostics.filter { $0.fields.contains(field) }.map(\.diagnostic)
    }

    /// The editor uses Core's throwing parser for both the inline field and Save gating.
    static func endpointValidation(_ typed: String) -> FieldValidation {
        let text = entered(typed)
        guard !text.isEmpty else { return .empty }
        do { _ = try Endpoint(text); return .valid }
        catch { return .invalid(UserStrings.diagnostic(error == .invalidPort ? .invalidPort : .invalidEndpoint)) }
    }

    /// Complete mapping, including parser-only codes that may be shown by a host summary.
    static func defaultFields(for code: ConfigDiagnostic.Code) -> Set<EditorField> {
        diagnosticTargets[code] ?? [.summary]
    }

    private static let diagnosticTargets: [ConfigDiagnostic.Code: Set<EditorField>] = [
        .unknownKey: [.summary], .ignoredHook: [.summary], .amneziaField: [.summary], .duplicateKey: [.summary],
        .unsupportedSetting: [.summary], .invalidDNS: [.dns, .dnsPolicy], .invalidKeepalive: [.peers],
        .noAddresses: [.addresses], .invalidCIDR: [.addresses], .noPeers: [.peers], .duplicatePeer: [.peers],
        .carrierRequiresSinglePeer: [.peers], .invalidKey: [.privateKey], .keyInUseElsewhere: [.privateKey],
        .invalidPort: [.listenPort], .invalidMTU: [.mtu], .dnsOutsideAllowedIPs: [.dns, .dnsPolicy],
        .ipv6PolicyRequired: [.ipv6Policy], .ipv6BlockedIPv4Only: [.ipv6Policy], .unusualMTU: [.mtu], .adjustedMTU: [.mtu],
        .unreadableComment: [.summary], .notUTF8Text: [.summary], .exclusionsInComment: [.exclusions],
        .limitExceeded: [.name, .addresses, .dns, .peers],
        .controlCharacter: [.name, .searchDomains, .dnsPolicy], .invalidEndpoint: [.peers, .transport],
        .keepaliveClampedByCarrier: [.peers, .transport], .exclusionPortEphemeral: [.exclusions],
        .missingDNS: [.dns], .noAllowedIPs: [.peers],
    ]
}

extension ProfileEditorModel {
    /// The MTU the draft stands for: as written when the tunnel can apply it, else the nearest value it can (see `TunnelMTU`).
    private var candidateMTU: UInt16? {
        let hasIPv6 = Self.parts(draft.addresses).contains { (try? IPAddressRange($0))?.isIPv6 == true }
        return TunnelMTU.resolve(text: draft.mtu, hasIPv6Address: hasIPv6)?.value
    }

    /// What was typed in a one-line field, without the spaces and line ends that come along when a value is pasted. The file
    /// reader drops them too.
    package static func entered(_ text: String) -> String {
        text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// The tunnel as the form holds it, in the form the file reader gives the same values (a keepalive or port of 0 is none,
    /// search domains are in lower case), so that an export can put an edit into the imported file.
    package var candidateProfile: TunnelProfile {
        var result = sourceProfile
        result.name = draft.name
        result.interface = InterfaceConfiguration(
            addresses: Self.parts(draft.addresses).compactMap { try? IPAddressRange($0) },
            listenPort: Self.number(draft.listenPort, minimum: 1), mtu: candidateMTU,
            dns: Self.parts(draft.dns).compactMap { try? DNSServer($0) },
            searchDomains: Self.parts(draft.searchDomains).map { $0.lowercased() }, publicKey: publicKey,
            installsNoRoutes: draft.installsNoRoutes,
        )
        result.peers = draft.peers.compactMap { peer in
            guard let key = try? PublicKey(base64: Self.entered(peer.publicKey)) else { return nil }
            return PeerConfiguration(
                publicKey: key,
                hasPresharedKey: peer.presharedReference != nil,
                allowedIPs: peer.allowedIPs.texts
                    .compactMap { try? IPAddressRange($0.trimmingCharacters(in: .whitespaces)) },
                endpoint: try? Endpoint(Self.entered(peer.endpoint)),
                persistentKeepalive: Self.number(peer.keepalive, minimum: 1),
            )
        }
        result.secrets.presharedKeys = [:]
        for peer in draft.peers {
            if let ref = peer.presharedReference,
               let key = try? PublicKey(base64: Self.entered(peer.publicKey))
            {
                result.secrets.presharedKeys[key] = ref
            }
        }
        result.protection = draft.protection; result.onDemand = draft.resolvedOnDemand; result.macOptions = draft.macOptions
        result.exclusions = Self.exclusions(draft.exclusions)
        result.hooks = draft.hooks
        return result
    }

    /// A missing address, server or AllowedIPs range stops activation, not saving: it stays listed, as a warning in plain words.
    private static func allowingIncomplete(_ issue: ConfigDiagnostic) -> ConfigDiagnostic {
        switch issue.code {
        case .noAddresses: ConfigDiagnostic(severity: .warning, code: .noAddresses, message: MacStrings.addAnAddressBeforeActivating)
        case .noPeers: ConfigDiagnostic(severity: .warning, code: .noPeers, message: MacStrings.addAServerBeforeActivating)
        case .noAllowedIPs: ConfigDiagnostic(severity: .warning, code: .noAllowedIPs, message: MacStrings.activationNeedsAllowedIPs)
        default: issue
        }
    }

    package static func parts(_ text: String) -> [String] {
        guard !entered(text).isEmpty else { return [] }
        return text.split(separator: ",", omittingEmptySubsequences: false).map { entered(String($0)) }
    }

    private var fieldDiagnostics: [EditorDiagnostic] {
        var issues: [EditorDiagnostic] = []
        func issue(_ code: ConfigDiagnostic.Code, _ field: EditorField, message: String? = nil) {
            issues.append(EditorDiagnostic(ConfigDiagnostic(severity: .error, code: code, message: message), fields: [field]))
        }
        if needsPrivateKey {
            issue(.invalidKey, .privateKey)
        }
        for field in keyErrors {
            issue(.invalidKey, field)
        }
        for part in Self.parts(draft.addresses) where (try? IPAddressRange(part)) == nil {
            issue(.invalidCIDR, .addresses)
        }
        // The parser refuses a file with more, so the draft could not come back from Edit as Text or an export.
        if Self.parts(draft.addresses).count > ParseLimits.default.maximumAddresses {
            issue(.limitExceeded, .addresses)
        }
        for part in Self.parts(draft.dns) where (try? DNSServer(part)) == nil {
            issue(.invalidDNS, .dns)
        }
        if !Self.entered(draft.listenPort).isEmpty, Self.number(draft.listenPort, minimum: 0) == nil {
            issue(.invalidPort, .listenPort)
        }
        if TunnelMTU.resolve(text: draft.mtu, hasIPv6Address: true) == nil {
            issue(.invalidMTU, .mtu)
        }
        for peer in draft.peers {
            validate(peer, into: &issues)
        }
        issues += exclusionDiagnostics
        for problem in draft.onDemandForm.issues {
            let code: ConfigDiagnostic.Code = switch problem {
            case .nameControl: .controlCharacter
            case .duplicate: .duplicateKey
            case .nameLength, .listLimit: .limitExceeded
            }
            issue(code, .onDemand, message: problem.message)
        }
        return issues
    }

    private func validate(_ peer: PeerEditorDraft, into issues: inout [EditorDiagnostic]) {
        func issue(_ code: ConfigDiagnostic.Code, _ field: EditorField, message: String? = nil) {
            issues.append(EditorDiagnostic(ConfigDiagnostic(severity: .error, code: code, message: message), fields: [field]))
        }
        if (try? PublicKey(base64: Self.entered(peer.publicKey))) == nil {
            issue(.invalidKey, .publicKey(peer.id))
        }
        if peer.presharedReference != nil, !hasPresharedKey(peer.id) {
            issue(.invalidKey, .presharedKey(peer.id))
        }
        let endpoint = Self.entered(peer.endpoint)
        if !endpoint.isEmpty {
            do { _ = try Endpoint(endpoint) }
            catch { issue(error == .invalidPort ? .invalidPort : .invalidEndpoint, .endpoint(peer.id)) }
        }
        for part in peer.allowedIPs.texts where (try? IPAddressRange(part.trimmingCharacters(in: .whitespaces))) == nil {
            issue(.invalidCIDR, .allowedIPs(peer.id))
        }
        if !Self.entered(peer.keepalive).isEmpty, Self.number(peer.keepalive, minimum: 0) == nil {
            issue(.invalidKeepalive, .keepalive(peer.id), message: EditorStrings.keepaliveLimit)
        }
    }

    private func fields(for issue: ConfigDiagnostic, in candidate: TunnelProfile) -> Set<EditorField> {
        switch issue.code {
        case .duplicatePeer:
            Set<EditorField>([.peers]).union(draft.peers.map { .publicKey($0.id) })
        case _ where Self.exclusionMessages.contains(issue.message): [.exclusions]
        case .invalidEndpoint where issue.message == UserStrings.invalidTransport: [.transport]
        case .invalidEndpoint: [.dnsPolicy, .peers]
        case .invalidDNS where candidate.hasInvalidSearchDomain || candidate.hasInvalidSplitDNS:
            Set([
                candidate.hasInvalidSearchDomain ? EditorField.searchDomains : nil,
                candidate.hasInvalidSplitDNS ? EditorField.dnsPolicy : nil,
            ].compactMap(\.self))
        default: Self.defaultFields(for: issue.code)
        }
    }

    private static func number(_ typed: String, minimum: UInt16) -> UInt16? {
        let text = entered(typed)
        guard !text.isEmpty, text.utf8.allSatisfy({ (48 ... 57).contains($0) }), let value = UInt16(text),
              value >= minimum else { return nil }
        return value
    }
}
