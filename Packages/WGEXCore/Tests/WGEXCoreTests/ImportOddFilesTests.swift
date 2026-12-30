// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore

/// Valid files that are odd (UTF-16, unfinished) are read and offered; files that are not usable stay refused.
private struct ImportOddFilesTests {
    private static func text(_ name: String) throws -> String {
        try String(decoding: CodecFixtures.conf(name), as: UTF8.self)
    }

    /// What a PowerShell redirect writes: the byte-order mark, then every unit in the given order.
    private static func utf16(_ text: String, bigEndian: Bool, mark: Bool = true) -> [UInt8] {
        let units = (mark ? [0xFEFF] : []) + Array(text.utf16)
        return units.flatMap { unit in
            bigEndian ? [UInt8(unit >> 8), UInt8(unit & 0xFF)] : [UInt8(unit & 0xFF), UInt8(unit >> 8)]
        }
    }

    // MARK: Encodings

    @Test(arguments: [false, true])
    func `UTF-16 with a byte-order mark imports like the same file in UTF-8`(bigEndian: Bool) throws {
        // The last line holds a character outside the basic plane, which UTF-16 writes as a surrogate pair.
        let text = try Self.text("single-peer-full-tunnel") + "# lock \u{1F512}\n"
        let expected = try parseWgQuick(Array(text.utf8))
        let parsed = try parseWgQuick(Self.utf16(text, bigEndian: bigEndian))
        #expect(parsed.profile.interface.publicKey == expected.profile.interface.publicKey)
        #expect(parsed.profile.interface.addresses == expected.profile.interface.addresses)
        #expect(parsed.profile.peers == expected.profile.peers)
        #expect(parsed.diagnostics == expected.diagnostics)
    }

    enum NotUTF8: CaseIterable {
        case utf16WithoutMark, utf16BigEndianWithoutMark, utf32WithMark, utf16CutShort, utf16LoneSurrogate

        func bytes() throws -> [UInt8] {
            let text = try ImportOddFilesTests.text("single-peer-full-tunnel")
            switch self {
            case .utf16WithoutMark: return ImportOddFilesTests.utf16(text, bigEndian: false, mark: false)
            case .utf16BigEndianWithoutMark: return ImportOddFilesTests.utf16(text, bigEndian: true, mark: false)
            case .utf32WithMark:
                return [0xFF, 0xFE, 0, 0] + text.unicodeScalars.flatMap { scalar in
                    (0 ..< 4).map { UInt8(truncatingIfNeeded: scalar.value >> ($0 * 8)) }
                }
            case .utf16CutShort: return Array(ImportOddFilesTests.utf16(text, bigEndian: false).dropLast())
            case .utf16LoneSurrogate:
                return ImportOddFilesTests.utf16("# x\n", bigEndian: false) + [0x00, 0xD8] + ImportOddFilesTests.utf16(
                    "\n",
                    bigEndian: false,
                    mark: false,
                )
            }
        }
    }

    @Test(arguments: NotUTF8.allCases)
    func `text that is not UTF-8 or marked UTF-16 is refused as not UTF-8`(kind: NotUTF8) throws {
        let bytes = try kind.bytes()
        #expect(throws: ConfigParseError.invalidUTF8) { _ = try parseWgQuick(bytes) }
    }

    // MARK: Unfinished files

    private static func review(_ file: String, admitsDrafts: Bool, existing: [TunnelProfile] = [], replacing: UUID? = nil) throws
        -> ImportEvaluation
    {
        let parsed = try parseWgQuick(CodecFixtures.conf(file), name: "Office")
        return ImportRules.evaluate(
            profile: parsed.profile, name: "Office", sourceDiagnostics: parsed.diagnostics, existing: existing, replacing: replacing,
            admitsDrafts: admitsDrafts,
        )
    }

    @Test(arguments: [
        ("no-address", ConfigDiagnostic.Code.noAddresses), ("empty-address-value", .noAddresses),
        ("no-peer", .noPeers), ("empty-allowedips", .noAllowedIPs),
    ])
    func `an unfinished file is offered with a warning where a draft can be stored`(file: String, code: ConfigDiagnostic.Code) throws {
        let result = try Self.review(file, admitsDrafts: true)
        #expect(result.diagnostics.filter { $0.severity == .error }.isEmpty)
        #expect(result.diagnostics.filter { $0.code == code }.map(\.severity) == [.warning])
    }

    @Test(arguments: [("no-address", ConfigDiagnostic.Code.noAddresses), ("no-peer", .noPeers)])
    func `where drafts cannot be stored the missing part stays an error`(file: String, code: ConfigDiagnostic.Code) throws {
        let result = try Self.review(file, admitsDrafts: false)
        #expect(result.diagnostics.contains { $0.code == code && $0.severity == .error })
    }

    @Test
    func `where drafts cannot be stored no range on any server stays an error`() throws {
        let result = try Self.review("empty-allowedips", admitsDrafts: false)
        #expect(result.diagnostics.contains { $0.code == .noAllowedIPs && $0.severity == .error })
    }

    @Test
    func `a tunnel is complete only with an address and a server that has a range`() throws {
        #expect(try parseWgQuick(CodecFixtures.conf("single-peer-full-tunnel"), name: "Office").profile.isComplete)
        for file in ["no-address", "no-peer", "empty-allowedips"] {
            #expect(try !parseWgQuick(CodecFixtures.conf(file), name: "Office").profile.isComplete, "\(file)")
        }
    }

    @Test(arguments: [true, false])
    func `a server that routes nothing beside one that does is a warning and nothing else`(admitsDrafts: Bool) throws {
        let parsed = try parseWgQuick(CodecFixtures.conf("peer-routes-nothing"), name: "Office")
        #expect(parsed.profile.isComplete)
        let result = try Self.review("peer-routes-nothing", admitsDrafts: admitsDrafts)
        #expect(result.diagnostics.filter { $0.severity == .error }.isEmpty)
        #expect(result.diagnostics.filter { $0.code == .noAllowedIPs }.map(\.message) == ["This peer routes nothing."])
    }

    @Test(arguments: ["no-address", "no-peer", "empty-allowedips"])
    func `an unfinished file cannot replace a complete tunnel and is added as a new one`(file: String) throws {
        let complete = try parseWgQuick(CodecFixtures.conf("single-peer-full-tunnel"), name: "Office").profile
        let result = try Self.review(file, admitsDrafts: true, existing: [complete], replacing: complete.id)
        #expect(result.candidate == complete.id && result.target == nil && result.replacementRefusedUnfinished)
        #expect(result.diagnostics.filter { $0.severity == .error }.isEmpty, "added as a new tunnel to finish")
    }

    @Test
    func `a file with an MTU below 1280 is imported as written with a warning`() throws {
        let parsed = try parseWgQuick(CodecFixtures.conf("mtu-below-1280"))
        #expect(parsed.profile.interface.mtu == 1000)
        #expect(parsed.diagnostics.contains { $0.code == .unusualMTU && $0.severity == .warning })
        #expect(!parsed.diagnostics.contains { $0.severity == .error })
    }

    @Test(arguments: ["no-private-key", "not-a-config"])
    func `a file with nothing to build a tunnel from is still refused`(file: String) throws {
        let expected: ConfigDiagnostic.Code = file == "no-private-key" ? .invalidKey : .unknownKey
        let bytes = try CodecFixtures.conf(file)
        do { _ = try parseWgQuick(bytes); Issue.record("Expected a refusal") }
        catch {
            guard case let .diagnostics(list) = error else { Issue.record("Expected diagnostics"); return }
            #expect(list.contains { $0.code == expected && $0.severity == .error })
        }
    }

    /// What the stock client reads and writes back out (its `TunnelConfiguration+WgQuickConfig`): port 0, a search domain and a
    /// host name with underscores, empty list items and the sections in any order.
    @Test
    func `values and orders the stock client accepts import and export unchanged`() throws {
        let bytes = try CodecFixtures.conf("stock-client-accepts")
        let parsed = try parseWgQuick(bytes)
        #expect(!parsed.diagnostics.contains { $0.severity == .error })
        #expect(parsed.profile.interface.listenPort == nil)
        #expect(parsed.profile.interface.addresses.count == 1)
        #expect(parsed.profile.interface.dns.map(\.stringRepresentation) == ["10.77.0.1"])
        #expect(parsed.profile.interface.searchDomains == ["_msdcs.corp_lan.example"])
        #expect(parsed.profile.peers.map { $0.endpoint?.host } == ["vpn_gate.example.test"])
        #expect(parsed.profile.isComplete)
        let plan = planWgQuickExport(parsed.profile)
        #expect(plan.fidelity == .original && plan.unusedLineCount == 0)
        // An edit lands in place although the server comes first in the file.
        var edited = parsed.profile
        edited.interface.listenPort = 51999; edited.peers[0].persistentKeepalive = 25
        let changed = planWgQuickExport(edited)
        #expect(changed.fidelity == .originalWithEdits)
        #expect(changed.text.contains("ListenPort = 51999\n") && !changed.text.contains("ListenPort = 0"))
        #expect(changed.text.contains("Endpoint = vpn_gate.example.test:51820\nPersistentKeepalive = 25\n\n[Interface]"))
    }

    @Test(arguments: ["DNS =", "DNS = , ,", "DNS = corp.example", "DNS = corp.example\nDNS = ,"])
    func `DNS lines without a resolver address warn once`(lines: String) throws {
        let parsed = try parseWgQuick(Array(CodecFixtures.minimal(interface: lines).utf8))
        #expect(parsed.profile.interface.dns.isEmpty)
        #expect(parsed.diagnostics.filter { $0.code == .missingDNS }.map(\.severity) == [.warning])
        let served = try parseWgQuick(Array(CodecFixtures.minimal(interface: lines + "\nDNS = 10.77.0.1").utf8))
        #expect(!served.diagnostics.contains { $0.code == .missingDNS })
    }

    // MARK: Wording

    @Test(arguments: [
        ("AmneziaWG", "an"),
        ("OpenVPN", "an"),
        ("Ember", "an"),
        ("WireGuard", "a"),
        ("Hamachi", "a"),
        ("Unix", "a"),
        ("Umbra", "an"),
    ])
    func `the article follows the product name`(name: String, article: String) {
        #expect(ImportMessages.indefiniteArticle(for: name) == article)
    }

    @Test
    func `the refusal of a variant uses the right article in every place it appears`() {
        let found = ImportMessages.variant(.amneziaWG, key: "Jc")
        #expect(found.hasPrefix("This is an AmneziaWG configuration (found Jc)."))
        #expect(UserStrings.diagnostic(.amneziaField).hasPrefix("This is an AmneziaWG configuration."))
    }
}
