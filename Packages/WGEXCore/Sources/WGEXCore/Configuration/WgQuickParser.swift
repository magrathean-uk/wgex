// SPDX-License-Identifier: MIT
// Adapted from wombat-vpn Packages/TunnelCore/Sources/TunnelCore/WgQuick.swift at a27bce1b6f25, MIT
// Adapted from wireguard-apple Sources/Shared/Model/TunnelConfiguration+WgQuickConfig.swift at 2fec12a6e1f6, MIT
import Foundation

/// The borrowed variant does not own the caller's storage. Prefer the wiping inout overload.
/// No complete input or secret value is converted to String.
public func parseWgQuick(
    _ bytes: borrowing [UInt8], limits: ParseLimits = .default,
) throws(ConfigParseError) -> ParsedConfiguration {
    try parseWgQuick(bytes, name: String("Tunnel".prefix(limits.maximumNameCharacters)), limits: limits)
}

public func parseWgQuick(
    _ bytes: borrowing [UInt8], name: String, limits: ParseLimits = .default,
) throws(ConfigParseError) -> ParsedConfiguration {
    do {
        var result: ParsedConfiguration?
        try bytes.withUnsafeBytes { raw in
            // UTF-16 with a byte-order mark is read as the UTF-8 text it stands for; the copy is wiped when parsing ends.
            if var converted = try ConfigurationUTF16.utf8(from: raw) {
                defer { wipeConfigurationInput(&converted) }
                try converted.withUnsafeBytes { text in
                    var parser = WgQuickParser(raw: text, limits: limits)
                    result = try parser.parse(name: name)
                }
            } else {
                var parser = WgQuickParser(raw: raw, limits: limits)
                result = try parser.parse(name: name)
            }
        }
        guard let parsed = consume result else { throw ConfigParseError.invalidUTF8 }
        return parsed
    } catch let error as ConfigParseError { throw error }
    catch { throw .diagnostics([ConfigDiagnostic(severity: .error, code: .invalidKey)]) }
}

/// Wipes the supplied array on success and failure. Any pre-existing COW aliases remain
/// the caller's responsibility; importers should give this overload uniquely owned storage.
public func parseWgQuick(
    _ bytes: inout [UInt8], limits: ParseLimits = .default,
) throws(ConfigParseError) -> ParsedConfiguration {
    defer { wipeConfigurationInput(&bytes) }
    return try parseWgQuick(bytes, limits: limits)
}

public func parseWgQuick(
    _ bytes: inout [UInt8], name: String, limits: ParseLimits = .default,
) throws(ConfigParseError) -> ParsedConfiguration {
    defer { wipeConfigurationInput(&bytes) }
    return try parseWgQuick(bytes, name: name, limits: limits)
}

private func wipeConfigurationInput(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { raw in
        if let base = raw.baseAddress {
            _ = memset_s(base, raw.count, 0, raw.count)
        }
    }
}

private struct WgQuickParser {
    private struct Field {
        let range: Range<Int>
        let line: Int
    }

    private struct Section {
        var fields: [String: Field] = [:]
        var lists: [String: [Field]] = [:]
        let line: Int
    }

    let raw: UnsafeRawBufferPointer
    let limits: ParseLimits
    private var interface: Section?
    private var peers: [Section] = []
    private var current = -1 // -1: outside, 0: interface, 1: peer
    private var diagnostics: [ConfigDiagnostic] = []
    private var replacements: [(Range<Int>, String)] = []
    /// Values the profile holds as settings (public keys, host names, kept hooks): never masked in the kept original.
    private var publicRanges: [Range<Int>] = []
    private var hookFields: [(phase: HookPhase, field: Field)] = []
    private var tableOff = false
    private var sawDNS = false
    private var references: [SecretRef: Range<Int>] = [:]
    private var secretCount = 0
    private var allowedCount = 0
    private var literalMarkers = Set<String>()
    private var exclusionFields: [Field] = []
    private var unreadableComment = false

    init(raw: UnsafeRawBufferPointer, limits: ParseLimits) {
        self.raw = raw; self.limits = limits
    }

    mutating func parse(name: String) throws -> ParsedConfiguration {
        guard raw.count <= limits.maximumBytes, !name.isEmpty,
              name.count <= limits.maximumNameCharacters else { throw failure(.limitExceeded) }
        guard !name.unicodeScalars
            .contains(where: { $0.properties.generalCategory == .control || $0.properties.generalCategory == .format })
        else { throw failure(.controlCharacter) }
        guard !PublicFieldSafety.containsKey(name.utf8) else { throw publicFieldFailure() }
        unreadableComment = try ConfigurationUTF8.validate(raw)
        literalMarkers = SecretPlaceholder.candidates(in: raw)
        try scan()
        guard let interface else { throw failure(.invalidKey) }
        var profile = TunnelProfile(name: name)
        var storage = try SecretBytes(zeroedCount: (peers.count + 1) * 32)
        guard let privateField = interface.fields["privatekey"] else { throw failure(.invalidKey, line: interface.line) }
        let privateRef = uniqueReference()
        profile.secrets.privateKey = privateRef
        try capture(privateField, reference: privateRef, into: &storage)
        let privateBytes = try SecretBytes(copying: storage, range: 0 ..< 32)
        profile.interface.publicKey = try PrivateKey(bytes: consume privateBytes).publicKey()
        try readInterface(interface, into: &profile)
        profile.interface.installsNoRoutes = tableOff
        readHooks(into: &profile)
        try readExclusions(into: &profile)
        var seen = Set<PublicKey>()
        for peer in peers {
            let parsed = try readPeer(peer, storage: &storage, profile: &profile)
            if !seen.insert(parsed.publicKey).inserted {
                diagnostics.append(ConfigDiagnostic(severity: .error, code: .duplicatePeer, line: peer.fields["publickey"]?.line))
            }
            profile.peers.append(parsed)
        }
        applyImportDefaults(to: &profile)
        guard !diagnostics.contains(where: { $0.severity == .error }) else { throw ConfigParseError.diagnostics(diagnostics) }
        if !sawDNS {
            diagnostics.append(ConfigDiagnostic(severity: .warning, code: .missingDNS, line: interface.line))
        }
        let original = redactedOriginal()
        profile.original = original
        let review = profile.validate()
        let secrets = try ParsedSecrets(bytes: consume storage, references: references)
        return ParsedConfiguration(profile: profile, diagnostics: diagnostics + review, secrets: consume secrets, original: original)
    }

    /// What the file does not say but the import settles without asking: an IPv4-only full tunnel blocks IPv6 outside the tunnel
    /// (owner decision 6a; the person may choose otherwise), and a comment that was not text is noted once.
    private mutating func applyImportDefaults(to profile: inout TunnelProfile) {
        if profile.isIPv4OnlyFullTunnel {
            profile.protection.ipv6Policy = .blockOutside
        }
        if unreadableComment {
            diagnostics.append(ConfigDiagnostic(severity: .warning, code: .unreadableComment))
        }
    }

    private func publicFieldFailure(line: Int? = nil) -> ConfigParseError {
        .diagnostics([ConfigDiagnostic(severity: .error, code: .invalidKey, line: line, message: UserStrings.secretInPublicField)])
    }

    private func failure(_ code: ConfigDiagnostic.Code, line: Int? = nil) -> ConfigParseError {
        .diagnostics([ConfigDiagnostic(severity: .error, code: code, line: line)])
    }

    private func trim(_ range: Range<Int>) -> Range<Int> {
        var start = range.lowerBound; var end = range.upperBound
        while start < end, raw[start] == 32 || raw[start] == 9 {
            start += 1
        }
        while end > start, raw[end - 1] == 32 || raw[end - 1] == 9 {
            end -= 1
        }
        return start ..< end
    }

    private func text(_ range: Range<Int>) -> String {
        String(decoding: raw[range], as: UTF8.self)
    }

    private mutating func scan() throws {
        var start = raw.count >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF ? 3 : 0
        var line = 1
        while start < raw.count {
            guard line <= limits.maximumLines else { throw failure(.limitExceeded, line: line) }
            let end = index(of: 10, in: start ..< raw.count) ?? raw.count
            var contentEnd = end
            if contentEnd > start, raw[contentEnd - 1] == 13 {
                guard end < raw.count else { throw failure(.controlCharacter, line: line) }
                contentEnd -= 1
            }
            let comment = index(of: 35, in: start ..< contentEnd) ?? contentEnd
            // A carriage return inside a comment is only a character of the comment.
            if index(of: 13, in: start ..< comment) != nil {
                throw failure(.controlCharacter, line: line)
            }
            let range = trim(start ..< comment)
            if !range.isEmpty {
                try scanLine(range, contentEnd: contentEnd, line: line)
            } else if comment < contentEnd {
                try scanDirective(comment + 1 ..< contentEnd, line: line)
            }
            start = end + 1; line += 1
        }
    }

    private mutating func scanLine(_ range: Range<Int>, contentEnd: Int, line: Int) throws {
        if raw[range.lowerBound] == 91 {
            try beginSection(range, line: line)
            return
        }
        guard let equals = raw[range].firstIndex(of: 61) else { throw failure(.unknownKey, line: line) }
        let keyRange = trim(range.lowerBound ..< equals)
        guard keyRange.count <= 19 else { throw failure(.unknownKey, line: line) }
        let key = text(keyRange).lowercased()
        let valueRange = trim(equals + 1 ..< range.upperBound)
        if let canonical = Self.amneziaKeys[key] {
            throw refuseVariant(.amneziaWG, key: canonical, line: line)
        }
        if current == 0, ["table", "fwmark", "saveconfig", "preup", "postup", "predown", "postdown"].contains(key) {
            scanIgnorable(key, value: valueRange, line: line)
            return
        }
        if !["privatekey", "presharedkey", "publickey"].contains(key),
           PublicFieldSafety.containsKey(raw[valueRange])
        {
            throw publicFieldFailure(line: line)
        }
        try validateKey(key, line: line)
        let field = Field(range: trim(equals + 1 ..< range.upperBound), line: line)
        try store(field, key: key)
    }

    private mutating func store(_ field: Field, key: String) throws {
        if key == "allowedips" {
            let count = itemCount(field)
            guard count <= limits.maximumAllowedIPs - allowedCount else { throw failure(.limitExceeded, line: field.line) }
            allowedCount += count
        }
        if current == 0 {
            if ["address", "dns"].contains(key) {
                if key == "dns", !field.range.isEmpty { sawDNS = true }
                interface?.lists[key, default: []].append(field)
            } else {
                guard interface?.fields.updateValue(field, forKey: key) == nil else { throw failure(.duplicateKey, line: field.line) }
            }
        } else if key == "allowedips" {
            peers[peers.count - 1].lists[key, default: []].append(field)
        } else {
            guard peers[peers.count - 1].fields.updateValue(field, forKey: key) == nil
            else { throw failure(.duplicateKey, line: field.line) }
        }
    }

    /// AmneziaWG obfuscation keys (and later revisions: S3/S4, I1-I5, J1-J3, ITime).
    private static let amneziaKeys: [String: String] = Dictionary(
        uniqueKeysWithValues: [
            "Jc",
            "Jmin",
            "Jmax",
            "S1",
            "S2",
            "S3",
            "S4",
            "H1",
            "H2",
            "H3",
            "H4",
            "I1",
            "I2",
            "I3",
            "I4",
            "I5",
            "J1",
            "J2",
            "J3",
            "ITime",
        ].map { ($0.lowercased(), $0) },
    )

    private func refuseVariant(_ variant: ConfigDiagnostic.Variant, key: String, line: Int) -> ConfigParseError {
        .diagnostics([ConfigDiagnostic(
            severity: .error, code: .amneziaField, line: line,
            message: ImportMessages.variant(variant, key: key), variant: variant,
        )])
    }

    private mutating func scanIgnorable(_ key: String, value: Range<Int>, line: Int) {
        if let phase = HookPhase(key: key) {
            hookFields.append((phase, Field(range: value, line: line)))
            return
        }
        switch key {
        case "table":
            let setting = text(value).lowercased()
            if setting == "off" { tableOff = true }
            else if setting == "auto" { tableOff = false }
            else {
                // The last Table line counts, as in wg-quick.
                tableOff = false
                diagnostics.append(ConfigDiagnostic(
                    severity: .warning,
                    code: .unsupportedSetting,
                    line: line,
                    message: ImportMessages.tableValue,
                ))
            }
        case "fwmark":
            diagnostics.append(ConfigDiagnostic(severity: .warning, code: .unsupportedSetting, line: line, message: ImportMessages.fwMark))
        default:
            diagnostics.append(ConfigDiagnostic(
                severity: .warning,
                code: .unsupportedSetting,
                line: line,
                message: ImportMessages.saveConfig,
            ))
        }
    }
}

private extension WgQuickParser {
    private mutating func readHooks(into profile: inout TunnelProfile) {
        for (phase, field) in hookFields {
            let bytes = raw[field.range]
            let none = HookClassification(category: .notConvertible)
            guard !bytes.isEmpty else {
                diagnostics.append(ConfigDiagnostic(
                    severity: .warning, code: .ignoredHook, line: field.line, message: ImportMessages.emptyHook, hook: none,
                    hookOutcome: .removedEmpty,
                ))
                continue
            }
            // A line whose key was masked, as a kept original read again has it, is the removed line, never a command to run.
            if PublicFieldSafety.containsKey(bytes) || text(field.range).contains(OriginalText.redactionMarker) {
                profile.hooks.append(HookLine(phase: phase, text: "", retained: false, line: field.line, classification: none))
                diagnostics.append(ConfigDiagnostic(
                    severity: .warning, code: .ignoredHook, line: field.line,
                    message: ImportMessages.hookNotRetained, hook: none,
                    hookOutcome: .removedKeyMaterial,
                ))
                continue
            }
            publicRanges.append(field.range)
            let value = text(field.range)
            let classification = HookClassifier.classify(value, phase: phase)
            profile.hooks.append(HookLine(phase: phase, text: value, line: field.line, classification: classification))
            diagnostics.append(ConfigDiagnostic(
                severity: .warning, code: .ignoredHook, line: field.line, message: ImportMessages.hook(classification),
                hook: classification, hookOutcome: .retained,
            ))
        }
    }

    private func validateKey(_ key: String, line: Int) throws {
        let keys = current == 0 ? ["privatekey", "listenport", "address", "dns", "mtu"] :
            ["publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"]
        guard current >= 0, keys.contains(key) else { throw failure(.unknownKey, line: line) }
    }

    private mutating func beginSection(_ range: Range<Int>, line: Int) throws {
        guard range.count <= 11 else { throw failure(.unknownKey, line: line) }
        switch text(range).lowercased() {
        case "[interface]":
            guard interface == nil else { throw failure(.duplicateKey, line: line) }
            interface = Section(line: line); current = 0
        case "[peer]":
            guard peers.count < limits.maximumPeers else { throw failure(.limitExceeded, line: line) }
            peers.append(Section(line: line)); current = 1
        case "[device]": throw refuseVariant(.amneziaWG, key: "[Device]", line: line)
        default: throw failure(.unknownKey, line: line)
        }
    }

    /// The items of a comma list. Empty ones (`DNS =`, a trailing comma) add nothing, as in the stock client.
    private func items(_ field: Field) -> [String] {
        text(field.range).split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    /// How many items `items` returns, counted before any text is made of them.
    private func itemCount(_ field: Field) -> Int {
        var count = 0, inItem = false
        for byte in raw[field.range] {
            if byte == 44 {
                inItem = false
            } else if !inItem, byte != 32, byte != 9 {
                inItem = true; count += 1
            }
        }
        return count
    }

    private func number(_ field: Field, code: ConfigDiagnostic.Code, allowZero: Bool = false) throws -> UInt16 {
        let value = text(field.range)
        guard !value.isEmpty, value.utf8.allSatisfy({ (48 ... 57).contains($0) }), let number = UInt16(value), allowZero || number > 0
        else { throw failure(code, line: field.line) }
        return number
    }

    /// `Address` and `AllowedIPs` values.
    private func ranges(_ field: Field) throws -> [IPAddressRange] {
        try items(field).map {
            do { return try IPAddressRange($0) } catch { throw failure(.invalidCIDR, line: field.line) }
        }
    }

    private func readAddresses(_ section: Section, into profile: inout TunnelProfile) throws {
        for field in section.lists["address"] ?? [] {
            let count = itemCount(field)
            guard count <= limits.maximumAddresses - profile.interface.addresses.count
            else { throw failure(.limitExceeded, line: field.line) }
            profile.interface.addresses += try ranges(field)
        }
    }

    private mutating func readInterface(_ section: Section, into profile: inout TunnelProfile) throws {
        try readAddresses(section, into: &profile)
        if let field = section.fields["listenport"] {
            // 0 means that the system chooses the port, which is what no `ListenPort` means.
            let port = try number(field, code: .invalidPort, allowZero: true)
            profile.interface.listenPort = port == 0 ? nil : port
        }
        if let field = section.fields["mtu"] {
            // Any number is imported; what the tunnel cannot apply is replaced and said so, the original text stays (TunnelMTU).
            guard let resolution = TunnelMTU.resolve(
                text: text(field.range), hasIPv6Address: profile.interface.addresses.contains(where: \.isIPv6),
            ) else { throw failure(.invalidMTU, line: field.line) }
            profile.interface.mtu = resolution.value
            if resolution.isAdjusted, let note = TunnelMTU.warning(resolution, line: field.line) {
                diagnostics.append(note)
            }
        }
        for field in section.lists["dns"] ?? [] {
            let values = items(field)
            guard values.count <= limits.maximumDNS - profile.interface.dns.count - profile.interface.searchDomains.count
            else { throw failure(
                .limitExceeded,
                line: field.line,
            ) }
            publicRanges.append(field.range)
            for value in values {
                if let server = try? DNSServer(value) {
                    profile.interface.dns.append(server)
                } else {
                    guard PublicFieldSafety.isSearchDomain(value) else { throw failure(.invalidDNS, line: field.line) }
                    profile.interface.searchDomains.append(value.lowercased())
                }
            }
        }
    }

    private mutating func readPeer(
        _ section: Section,
        storage: inout SecretBytes,
        profile: inout TunnelProfile,
    ) throws -> PeerConfiguration {
        guard let field = section.fields["publickey"] else { throw failure(.invalidKey, line: section.line) }
        let publicKey: PublicKey
        do { publicKey = try PublicKey(parsing: UnsafeRawBufferPointer(rebasing: raw[field.range]), encoding: .base64) }
        catch { throw failure(.invalidKey, line: field.line) }
        publicRanges.append(field.range)
        var peer = PeerConfiguration(publicKey: publicKey, allowedIPs: [])
        if let field = section.fields["presharedkey"] {
            let reference = uniqueReference()
            try capture(field, reference: reference, into: &storage)
            profile.secrets.presharedKeys[publicKey] = reference
            peer.hasPresharedKey = true
        }
        for field in section.lists["allowedips"] ?? [] {
            peer.allowedIPs += try ranges(field)
        }
        if let field = section.fields["endpoint"] {
            do { peer.endpoint = try Endpoint(text(field.range)) }
            catch { throw failure(error == .invalidPort ? .invalidPort : .invalidEndpoint, line: field.line) }
            publicRanges.append(field.range)
        }
        if let field = section.fields["persistentkeepalive"] {
            if text(field.range).lowercased() != "off" {
                let value = try number(field, code: .invalidKeepalive, allowZero: true)
                peer.persistentKeepalive = value == 0 ? nil : value
            }
        }
        return peer
    }
}

private extension WgQuickParser {
    /// A whole-line `# WGEX-Exclude = ...` comment in [Interface] carries exclusions (DEC-087); other apps ignore it.
    private mutating func scanDirective(_ range: Range<Int>, line: Int) throws {
        let content = trim(range)
        let key = TunnelExclusions.wgQuickKey.lowercased()
        guard current == 0, let equals = raw[content].firstIndex(of: 61),
              text(trim(content.lowerBound ..< equals)).lowercased() == key else { return }
        let valueRange = trim(equals + 1 ..< content.upperBound)
        // The directive is a setting, not prose: its value is read as UTF-8 text like any other value.
        guard ConfigurationUTF8.isUTF8(raw, valueRange) else { throw failure(.notUTF8Text, line: line) }
        if PublicFieldSafety.containsKey(raw[valueRange]) {
            throw publicFieldFailure(line: line)
        }
        exclusionFields.append(Field(range: valueRange, line: line))
    }

    private mutating func readExclusions(into profile: inout TunnelProfile) throws {
        for field in exclusionFields {
            var added: [String] = []
            publicRanges.append(field.range)
            for item in items(field) {
                let entry: TunnelExclusions.Entry
                do throws(ConfigurationError) { entry = try TunnelExclusions.entry(item) }
                catch { throw failure(error == .invalidPort ? .invalidPort : .invalidCIDR, line: field.line) }
                if case let .port(port) = entry, port.touchesEphemeralRange {
                    throw failure(.exclusionPortEphemeral, line: field.line)
                }
                let before = profile.exclusions.count + profile.exclusions.ports.count
                profile.exclusions.append(entry)
                if profile.exclusions.count + profile.exclusions.ports.count > before { added.append(entry.text) }
                guard profile.exclusions.count <= TunnelExclusions.maximumEntries,
                      profile.exclusions.ports.count <= TunnelExclusions.maximumPortEntries
                else { throw failure(.limitExceeded, line: field.line) }
            }
            if !added.isEmpty {
                diagnostics.append(ConfigDiagnostic(
                    severity: .warning, code: .exclusionsInComment, line: field.line,
                    message: ImportMessages.exclusionsInComment(added),
                ))
            }
        }
    }

    func index(of byte: Int32, in range: Range<Int>) -> Int? {
        guard let base = raw.baseAddress, let match = memchr(base + range.lowerBound, byte, range.count) else { return nil }
        return base.distance(to: UnsafeRawPointer(match))
    }

    private func uniqueReference() -> SecretRef {
        // Avoid mistaking an existing marker in a comment for an inserted placeholder.
        var reference = SecretRef.daemonStore(id: UUID())
        while literalMarkers.contains(reference.placeholder) || references[reference] != nil {
            reference = .daemonStore(id: UUID())
        }
        return reference
    }

    private mutating func capture(_ field: Field, reference: SecretRef, into storage: inout SecretBytes) throws {
        let target = secretCount * 32 ..< (secretCount + 1) * 32
        do {
            try storage.withUnsafeMutableBytes {
                try ByteCodec.decode(
                    UnsafeRawBufferPointer(rebasing: raw[field.range]),
                    into: UnsafeMutableRawBufferPointer(rebasing: $0[target]),
                    encoding: .base64,
                )
            }
        } catch { throw failure(.invalidKey, line: field.line) }
        secretCount += 1; references[reference] = target
        replacements.append((field.range, reference.placeholder))
    }

    private func redactedOriginal() -> OriginalText {
        OriginalText(redacting: raw, secrets: replacements, publicValues: publicRanges)
    }
}
