// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore

/// A valid WireGuard file is never refused for its MTU, for bytes in a comment, or for an IPv4-only tunnel's IPv6 policy.
private struct ImportFidelityTests {
    private static func text(
        interface: String = "",
        addresses: String = "10.77.0.2/32",
        allowedIPs: String = "10.77.0.0/24",
    ) throws -> String {
        try CodecFixtures.minimal(interface: interface)
            .replacingOccurrences(of: "10.77.0.2/32", with: addresses)
            .replacingOccurrences(of: "AllowedIPs = 10.77.0.0/24", with: "AllowedIPs = \(allowedIPs)")
    }

    private static func codes(_ parsed: borrowing ParsedConfiguration) -> [ConfigDiagnostic.Code] {
        parsed.diagnostics.map(\.code)
    }

    // MARK: MTU

    @Test(arguments: [
        (1200, false, true), (576, false, true), (1280, true, false), (1500, true, false), (1420, false, false),
    ])
    func `an MTU the tunnel can apply is kept as written, and called unusual outside 1280 to 1500`(
        mtu: UInt16, ipv6: Bool, unusual: Bool,
    ) throws {
        let parsed = try parseWgQuick(Array(Self.text(interface: "MTU = \(mtu)", addresses: ipv6 ? "fd77::2/128" : "10.77.0.2/32").utf8))
        #expect(parsed.profile.interface.mtu == mtu)
        #expect(!parsed.diagnostics.contains { $0.severity == .error })
        #expect(Self.codes(parsed).contains(.unusualMTU) == unusual)
        #expect(!Self.codes(parsed).contains(.adjustedMTU))
    }

    @Test(arguments: [
        (575, false, UInt16?.some(576)), (1200, true, 1280), (9000, false, 1500), (9000, true, 1500), (70000, false, 1500), (0, false, nil),
    ])
    func `an MTU the tunnel cannot apply is imported, the text is kept and the warning names the value used`(
        mtu: Int, ipv6: Bool, used: UInt16?,
    ) throws {
        let parsed = try parseWgQuick(Array(Self.text(interface: "MTU = \(mtu)", addresses: ipv6 ? "fd77::2/128" : "10.77.0.2/32").utf8))
        #expect(parsed.profile.interface.mtu == used)
        let warning = try #require(parsed.diagnostics.first { $0.code == .adjustedMTU })
        #expect(warning.severity == .warning)
        #expect(warning.line != nil)
        #expect(warning.message.contains("MTU = \(mtu)"))
        #expect(warning.message.contains(used.map(String.init) ?? "pick the MTU itself"))
        #expect(!parsed.diagnostics.contains { $0.severity == .error })
        #expect(parsed.profile.original?.text.contains("MTU = \(mtu)") == true)
    }

    @Test
    func `an empty MTU is no MTU, and text that is not a number is still an error naming its line`() throws {
        let empty = try parseWgQuick(Array(Self.text(interface: "MTU =").utf8))
        #expect(empty.profile.interface.mtu == nil)
        #expect(!Self.codes(empty).contains(.adjustedMTU) && !Self.codes(empty).contains(.unusualMTU))
        for bad in ["5x", "-1", "+1400", "14 00"] {
            let text = try Self.text(interface: "MTU = \(bad)")
            do { _ = try parseWgQuick(Array(text.utf8)); Issue.record("Expected an error for \(bad)") }
            catch let ConfigParseError.diagnostics(issues) { #expect(issues.contains { $0.code == .invalidMTU && $0.line == 4 }) }
        }
    }

    // MARK: Comments

    @Test(arguments: [
        [0xE9], [0xFF, 0xFE], [0xC3], [0x80, 0x0D, 0x00, 0x01],
    ] as [[UInt8]])
    func `bytes that are not text in a comment never refuse the file`(bytes: [UInt8]) throws {
        let head = Array("# Name ".utf8) + bytes + Array(" name\n".utf8)
        let tail = Array("PersistentKeepalive = 25 # ".utf8) + bytes + Array("\n# end".utf8) + bytes
        let source = try Array(Self.text().utf8)
        var input = head + source + tail
        let parsed = try parseWgQuick(&input)
        #expect(input.allSatisfy { $0 == 0 }, "the input buffer is still wiped")
        #expect(parsed.profile.peers.first?.persistentKeepalive == 25)
        #expect(Self.codes(parsed).filter { $0 == .unreadableComment }.count == 1)
        #expect(parsed.diagnostics.first { $0.code == .unreadableComment }?.severity == .warning)
        // The stored copy cannot hold raw bytes: they became the replacement character, and nothing else changed.
        let stored = try #require(parsed.profile.original?.text)
        #expect(stored.contains("# Name ") && stored.contains("\u{FFFD}"))
        #expect(stored.contains("$WGEX_SECRET:"))
        // The original export is the stored text with the keys back, and says it is not the file byte for byte.
        #expect(parsed.original.wasRedacted)
        let exported = try exportOriginalWgQuick(parsed.original, secrets: parsed.secrets)
        var restored = exported.bytes.withUnsafeBytes { Array($0) }
        let again = try parseWgQuick(&restored)
        #expect(again.profile.peers.first?.persistentKeepalive == 25)
        var edited = parsed.original
        edited.text += "x"
        #expect(throws: ConfigurationError.invalidSecretReference) { _ = try exportOriginalWgQuick(edited, secrets: parsed.secrets) }
    }

    @Test(arguments: [
        "\u{1B}[2K\u{1B}[1A", "\u{202E}", "\rEndpoint = 203.0.113.9:51820", "\u{0}\u{7F}\u{85}",
        "\u{2028}AllowedIPs = ::/0", "\u{2029}",
    ])
    func `control and format characters in a comment never reach the stored copy`(hostile: String) throws {
        let source = try Self.text().replacingOccurrences(of: "\n", with: "\r\n")
        let parsed = try parseWgQuick(Array(("# note \(hostile) end\r\n" + source + "# last \(hostile)").utf8))
        #expect(Self.codes(parsed).filter { $0 == .unreadableComment }.count == 1)
        let stored = try #require(parsed.profile.original?.text)
        #expect(stored.hasPrefix("# note \u{FFFD}") && stored.contains(" end\r\n") && stored.contains("# last \u{FFFD}"))
        _ = try exportOriginalWgQuick(parsed.original, secrets: parsed.secrets)
        // Nothing that could redraw or reorder what is shown is left; tabs and the CRLF line endings are untouched.
        let scalars = Array(stored.unicodeScalars)
        for (index, scalar) in scalars.enumerated() where scalar != "\n" && scalar != "\t" {
            let category = scalar.properties.generalCategory
            let endsLine = scalar == "\r" && index + 1 < scalars.count && scalars[index + 1] == "\n"
            let forbidden: Set<Unicode.GeneralCategory> = [.control, .format, .lineSeparator, .paragraphSeparator]
            #expect(endsLine || !forbidden.contains(category), "U+\(String(scalar.value, radix: 16)) at \(index)")
        }
        #expect(stored.components(separatedBy: "\r\n").count == source.components(separatedBy: "\r\n").count + 1)
    }

    @Test(arguments: ["\u{2028}", "\u{2029}"])
    func `a line separator outside a comment refuses the file, as other clients read a second line there`(separator: String) throws {
        let hidden = "SaveConfig = true\(separator)Address = 192.0.2.4/32"
        let source = try Self.text().replacingOccurrences(of: "[Interface]\n", with: "[Interface]\n\(hidden)\n")
        #expect(throws: ConfigParseError.self) { _ = try parseWgQuick(Array(source.utf8)) }
    }

    @Test
    func `a comment that is readable text raises no warning`() throws {
        let parsed = try parseWgQuick(Array((Self.text() + "# name \u{E9} \u{1F512}\n").utf8))
        #expect(!Self.codes(parsed).contains(.unreadableComment))
    }

    @Test(arguments: ["ListenPort = 5\u{1}", "# WGEX-Exclude = 10.0.0.0/8 \u{1}", "DNS = 10.77.0.1, c\u{1}.example"])
    func `bytes that are not text in a value or an exclusion directive are an error naming the line`(line: String) throws {
        var input = try Self.text(interface: line).utf8.map { $0 == 1 ? 0xE9 : $0 }
        do { _ = try parseWgQuick(&input); Issue.record("Expected a refusal") }
        catch let ConfigParseError.diagnostics(issues) { #expect(issues.contains { $0.code == .notUTF8Text && $0.line == 4 }) }
    }

    // MARK: IPv6 on IPv4-only tunnels

    @Test(arguments: ["10.77.0.2/32", "10.77.0.2/32, fd77::2/128"])
    func `a full IPv4-only tunnel imports, blocks IPv6 and says so once, whatever addresses it has`(addresses: String) throws {
        let parsed = try parseWgQuick(Array(Self.text(addresses: addresses, allowedIPs: "0.0.0.0/0").utf8))
        #expect(!parsed.diagnostics.contains { $0.severity == .error })
        #expect(parsed.profile.protection.ipv6Policy == .blockOutside)
        #expect(Self.codes(parsed).filter { $0 == .ipv6BlockedIPv4Only }.count == 1)
        #expect(!Self.codes(parsed).contains(.ipv6PolicyRequired))
        // The person's other choice is kept in the review.
        var allowed = parsed.profile
        allowed.protection.ipv6Policy = .allowOutside
        #expect(!allowed.validate().contains { $0.code == .ipv6BlockedIPv4Only })
    }

    @Test(arguments: ["0.0.0.0/0, ::/0", "10.77.0.0/24"])
    func `a tunnel that is not a full IPv4-only one keeps its policy and has no IPv6 line`(allowedIPs: String) throws {
        let parsed = try parseWgQuick(Array(Self.text(allowedIPs: allowedIPs).utf8))
        #expect(parsed.profile.protection.ipv6Policy == .tunnel)
        #expect(!Self.codes(parsed).contains(.ipv6BlockedIPv4Only))
    }
}
