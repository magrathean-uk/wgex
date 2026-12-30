// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXProfileStore

/// #13: a configuration that is parsed, saved, exported and read again by a fresh store keeps every setting WGEX
/// recognises. Synthetic fixtures only (Tests/Fixtures/conf, keys under Tests/Fixtures/keys).
package struct RoundTripSerialisationTests {
    package static func fixtureURL(_ path: String) -> URL {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0 ..< 5 { url.deleteLastPathComponent() }
        return url.appendingPathComponent("Tests/Fixtures/\(path)")
    }

    package static let fixtureNames = [
        "single-peer-full-tunnel", "multi-peer-split", "ipv6-dual-stack", "with-hooks-rejected", "crlf-bom",
        "comments-and-whitespace", "server-two-peers", "hooks-classified", "table-off", "no-dns", "interop-repeated-address",
        "interop-repeated-dns", "interop-repeated-allowedips", "interop-ignored-fwmark", "interop-ignored-saveconfig",
        "interop-ignored-table", "interop-ignored-preup", "interop-ignored-postup", "interop-ignored-predown",
        "interop-ignored-postdown",
    ]

    package static func parse(_ text: String, name: String = "Round Trip") throws -> ParsedConfiguration {
        var bytes = Array(text.utf8)
        return try parseWgQuick(&bytes, name: name)
    }

    package static func export(_ parsed: borrowing ParsedConfiguration) throws -> String {
        let text = try serialiseWgQuick(parsed.profile, secrets: parsed.secrets)
        return text.bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
    }

    package static func export(_ profile: TunnelProfile, secrets: borrowing ParsedSecrets) throws -> String {
        let text = try serialiseWgQuick(profile, secrets: secrets)
        return text.bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
    }

    /// The settings a round trip must keep: everything but the identity, timestamps and the retained original.
    fileprivate struct Settings: Equatable {
        fileprivate var interface: InterfaceConfiguration
        fileprivate var peers: [PeerConfiguration]
        fileprivate var hooks: [HookLine]
        fileprivate var exclusions: TunnelExclusions
        fileprivate init(_ profile: TunnelProfile) {
            var interface = profile.interface
            interface.publicKey = profile.interface.publicKey
            self.interface = interface; peers = profile.peers
            // Line numbers describe the file a hook came from, not the hook.
            // The export groups hooks by phase, as wg-quick runs them; order within a phase is file order.
            hooks = HookPhase.allCases.flatMap { phase in
                profile.hooks.filter { $0.phase == phase }.map { var copy = $0; copy.line = nil; return copy }
            }
            exclusions = profile.exclusions
        }
    }

    @Test(arguments: fixtureNames)
    private func `every fixture survives parse, export and reimport with the same settings, hooks and secrets`(_ fixture: String) throws {
        let source = try String(contentsOf: Self.fixtureURL("conf/\(fixture).conf"), encoding: .utf8)
        let first = try Self.parse(source)
        let exported = try Self.export(first)
        let second = try Self.parse(exported)
        #expect(Settings(first.profile) == Settings(second.profile))
        // A second export is byte-identical: the export is a fixed point, keys included.
        #expect(try Self.export(second) == exported)
        // Hook text is verbatim and consent pins agree, so consent given before an export still applies after it.
        #expect(first.profile.hooksConsentHash == second.profile.hooksConsentHash)
        // Warnings about what WGEX recognised and kept come back; warnings about dropped settings do not invent errors.
        let kept = Set(second.diagnostics.map(\.code))
        #expect(!first.diagnostics.contains { $0.severity == .error })
        #expect(!second.diagnostics.contains { $0.severity == .error })
        // The parser itself blocks IPv6 for a full IPv4-only tunnel, and says so; no other fixture is touched.
        let blocked = first.diagnostics.contains { $0.code == .ipv6BlockedIPv4Only }
        #expect(blocked == (first.profile.protection.ipv6Policy == .blockOutside))
        for diagnostic in first.diagnostics where diagnostic.code == .ignoredHook && diagnostic.hookRetained {
            #expect(kept.contains(.ignoredHook))
        }
        #expect(first.diagnostics.contains { $0.code == .missingDNS } == second.diagnostics.contains { $0.code == .missingDNS })
    }

    @Test(arguments: fixtureNames)
    private func `a fresh store reads back what the first one saved and exports the same text`(_ fixture: String) async throws {
        let source = try String(contentsOf: Self.fixtureURL("conf/\(fixture).conf"), encoding: .utf8)
        let first = try Self.parse(source)
        let exported = try Self.export(first)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-rt-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let profile = first.profile.importedCopy(id: first.profile.id, macOptions: first.profile.macOptions)
        try await ProfileStore(container: root, admitsIncomplete: true).save(profile)
        let loaded = try await ProfileStore(container: root, admitsIncomplete: true).list()
        #expect(loaded == [profile])
        // What is exported is the document the fresh store read, not the first parse again.
        let stored = try #require(loaded.first)
        let reexported = try Self.export(stored, secrets: first.secrets)
        #expect(reexported == exported)
        let reread = try Self.parse(reexported)
        #expect(Settings(stored) == Settings(reread.profile))
    }

    @Test(arguments: fixtureNames)
    private func `the retained original exports after a fresh-store load as the file that was imported`(_ fixture: String) async throws {
        let source = try String(contentsOf: Self.fixtureURL("conf/\(fixture).conf"), encoding: .utf8)
        let parsed = try Self.parse(source)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-rt-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let profile = parsed.profile
        try await ProfileStore(container: root, admitsIncomplete: true).save(profile)
        let loaded = try #require(try await ProfileStore(container: root, admitsIncomplete: true).list().first)
        let original = try #require(loaded.original)
        #expect(original.text == parsed.original.text)
        // The stored form carries no digest of the raw import; the export is planned from the document alone.
        #expect(original.sha256OfOriginal.isEmpty && original.sha256OfRedactedOriginal == nil)
        let restored = try restoreWgQuickPlan(planWgQuickExport(loaded), secrets: parsed.secrets)
        let text = restored.bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        if !parsed.original.wasRedacted {
            #expect(text == source)
        }
        #expect(!text.contains("$WGEX_SECRET:"))
        // Redacted values may not come back, but what does come back is a file WGEX reads again with the same settings.
        let again = try Self.parse(text)
        #expect(Settings(again.profile).peers == Settings(loaded).peers && Settings(again.profile).interface == Settings(loaded).interface)
        // The public document on disk holds placeholders, never a key.
        let documents = try FileManager.default.contentsOfDirectory(
            at: root.appendingPathComponent("profiles"),
            includingPropertiesForKeys: nil,
        )
        for document in documents {
            let json = try String(contentsOf: document, encoding: .utf8)
            let secrets = source.split(whereSeparator: \.isNewline).filter {
                let line = $0.lowercased().replacingOccurrences(of: " ", with: "")
                return line.hasPrefix("privatekey=") || line.hasPrefix("presharedkey=")
            }.compactMap { $0.split(separator: "=", maxSplits: 1).last }.map { $0.trimmingCharacters(in: .whitespaces) }
            #expect(!secrets.isEmpty)
            for key in secrets {
                #expect(!json.contains(key))
            }
        }
    }
}
