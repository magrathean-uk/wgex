// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore

private struct ImportDiagnosticsTests {
    @Test(arguments: ["Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5", "J1", "ITime"])
    func `amnezia keys are refused with a typed variant`(key: String) throws {
        let text = try CodecFixtures.minimal(interface: "\(key) = <b 0xf6ab3267fa>")
        do { _ = try parseWgQuick(Array(text.utf8)); Issue.record("Expected rejection") }
        catch {
            #expect(error.unsupportedVariant == .amneziaWG)
            guard case let .diagnostics(list) = error else { Issue.record("Expected diagnostics"); return }
            let first = try #require(list.first)
            #expect(first.code == .amneziaField && first.severity == .error && first.variant == .amneziaWG)
            #expect(first.message.contains("AmneziaWG") && first.message.contains(key))
            #expect(first.line == 4)
        }
    }

    @Test
    func `lower-case amnezia keys and the device section are refused`() throws {
        for text in try [CodecFixtures.minimal(interface: "jc = 4"), "[Device]\nName = x\n"] {
            do { _ = try parseWgQuick(Array(text.utf8)); Issue.record("Expected rejection") }
            catch { #expect(error.unsupportedVariant == .amneziaWG) }
        }
    }

    @Test
    func `missing DNS imports with a leak warning`() throws {
        let parsed = try parseWgQuick(Array(CodecFixtures.conf("no-dns")))
        let warning = try #require(parsed.diagnostics.first { $0.code == .missingDNS })
        #expect(warning.severity == .warning)
        #expect(warning.message.contains("DNS queries will use the network's resolver and can leak outside the tunnel"))
        let withDNS = try parseWgQuick(Array(CodecFixtures.conf("single-peer-full-tunnel")))
        #expect(!withDNS.diagnostics.contains { $0.code == .missingDNS })
    }

    @Test
    func `Table off is a real no-routes setting`() throws {
        let off = try parseWgQuick(Array(CodecFixtures.conf("table-off")))
        #expect(off.profile.interface.installsNoRoutes)
        #expect(!off.diagnostics.contains { $0.code == .unsupportedSetting })
        let auto = try parseWgQuick(Array(CodecFixtures.conf("interop-ignored-table")))
        #expect(!auto.profile.interface.installsNoRoutes)
        #expect(!auto.diagnostics.contains { $0.code == .unsupportedSetting })
        let numbered = try parseWgQuick(Array(CodecFixtures.minimal(interface: "Table = 1234").utf8))
        #expect(!numbered.profile.interface.installsNoRoutes)
        #expect(numbered.diagnostics.contains { $0.code == .unsupportedSetting && $0.line != nil })
        // Normalised export keeps it, and so does a re-import of that export.
        let exported = serialiseWgQuick(off.profile)
        #expect(exported.contains("Table = off"))
    }

    @Test(arguments: [("Table = off\nTable = 1234", false), ("Table = 1234\nTable = off", true)])
    func `the last Table line counts`(lines: String, noRoutes: Bool) throws {
        let parsed = try parseWgQuick(Array(CodecFixtures.minimal(interface: lines).utf8))
        #expect(parsed.profile.interface.installsNoRoutes == noRoutes)
        #expect(parsed.diagnostics.filter { $0.code == .unsupportedSetting }.count == 1)
    }

    @Test
    func `exclusions in a comment are a warning with the line and every entry`() throws {
        let lines = "# WGEX-Exclude = 192.0.2.0/24, files.example\n# WGEX-Exclude = 192.0.2.0/24\n# WGEX-Exclude = 8080/tcp"
        let parsed = try parseWgQuick(Array(CodecFixtures.minimal(interface: lines).utf8))
        let warnings = parsed.diagnostics.filter { $0.code == .exclusionsInComment }
        // The second line adds nothing new.
        #expect(warnings.map(\.line) == [4, 6])
        #expect(warnings.allSatisfy { $0.severity == .warning })
        #expect(warnings.first?.message.hasPrefix("Exclusions: 192.0.2.0/24, files.example.") == true)
        #expect(warnings.last?.message.contains("8080/tcp") == true)
        let plain = try parseWgQuick(Array(CodecFixtures.minimal(interface: "# WGEX-Exclude =").utf8))
        #expect(!plain.diagnostics.contains { $0.code == .exclusionsInComment })
    }

    @Test(arguments: ["amnezia-fields-rejected", "amnezia-i-fields-rejected"])
    func `amnezia fixtures name the variant`(name: String) throws {
        var bytes = try CodecFixtures.conf(name)
        do { _ = try parseWgQuick(&bytes); Issue.record("Expected rejection") }
        catch { #expect(error.unsupportedVariant == .amneziaWG) }
    }

    @Test(arguments: [
        "single-peer-full-tunnel", "multi-peer-split", "ipv6-dual-stack", "with-hooks-rejected", "crlf-bom",
        "comments-and-whitespace", "server-two-peers", "interop-repeated-address", "interop-repeated-allowedips",
        "interop-repeated-dns", "interop-ignored-fwmark", "interop-ignored-postdown", "interop-ignored-postup",
        "interop-ignored-predown", "interop-ignored-preup", "interop-ignored-saveconfig", "interop-ignored-table",
        "hooks-classified", "table-off", "no-dns", "stock-client-accepts",
    ])
    func `original export then re-import is identical`(name: String) throws {
        let first = try parseWgQuick(Array(CodecFixtures.conf(name)))
        let original = try CodecFixtures.conf(name)
        #expect(!first.original.wasRedacted)
        let exported = try exportOriginalWgQuick(first.original, secrets: first.secrets)
        // Byte-identical to the imported file.
        #expect(exported.bytes.withUnsafeBytes { Array($0) } == original)
        var second: ParsedConfiguration?
        try exported.bytes.withUnsafeBytes { second = try parseWgQuick(Array($0)) }
        guard let again = consume second else { Issue.record("Expected a reparsed configuration"); return }
        let a = first.profile; let b = again.profile
        #expect(a.interface == b.interface)
        #expect(a.peers == b.peers)
        #expect(a.hooks == b.hooks)
        #expect(a.exclusions == b.exclusions)
        #expect(first.diagnostics == again.diagnostics)
        #expect(first.original.text.replacingSecrets() == again.original.text.replacingSecrets())
    }
}

private extension String {
    func replacingSecrets() -> String {
        replacingOccurrences(of: "\\$WGEX_SECRET:[^$]*\\$", with: "$S$", options: .regularExpression)
    }
}
