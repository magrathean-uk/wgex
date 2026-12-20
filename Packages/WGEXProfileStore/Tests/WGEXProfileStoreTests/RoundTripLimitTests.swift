// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import Testing
import WGEXCore
import WGEXProfileStore

/// #13: the parser's bounds are exact on the way in and an export of a tunnel at a bound reads back whole, so a backup
/// never holds a tunnel its own import would refuse.
private struct RoundTripLimitTests {
    private static func key(_ seed: Int) -> String {
        Data(SHA256.hash(data: Data("wgex-b7-synthetic-\(seed)".utf8))).base64EncodedString()
    }

    private static func publicKey(_ seed: Int) -> String {
        let secret = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(base64Encoded: key(seed)) ?? Data())
        return (secret?.publicKey.rawRepresentation ?? Data()).base64EncodedString()
    }

    private static let head = "[Interface]\nPrivateKey = \(key(1))\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\n"

    private static func peer(_ index: Int, allowed: String? = nil) -> String {
        "\n[Peer]\nPublicKey = \(publicKey(100 + index))\nAllowedIPs = \(allowed ?? "10.78.\(index / 250).\(index % 250)/32")\nEndpoint = 192.0.2.1:51820\n"
    }

    /// Three lines and no blank separator: the most peers a file can hold under the line bound.
    private static func compactPeer(_ index: Int) -> String {
        "[Peer]\nPublicKey = \(publicKey(100 + index))\nAllowedIPs = 10.78.\(index / 250).\(index % 250)/32\n"
    }

    private func parse(_ text: String, name: String = "Limit") throws -> ParsedConfiguration {
        var bytes = Array(text.utf8)
        return try parseWgQuick(&bytes, name: name)
    }

    private func refused(_ text: String, name: String = "Limit") -> Bool {
        do { _ = try parse(text, name: name); return false } catch let error as ConfigParseError {
            if case let .diagnostics(list) = error { return list.contains { $0.code == .limitExceeded } }
            return true
        } catch { return false }
    }

    /// An exact-limit tunnel parses, exports, and parses again to the same peers, addresses and DNS.
    private func roundTrips(_ text: String, name: String = "Limit") throws {
        let first = try parse(text, name: name)
        let exported = try RoundTripSerialisationTests.export(first)
        let second = try parse(exported, name: name)
        #expect(second.profile.peers == first.profile.peers)
        #expect(second.profile.interface == first.profile.interface)
        #expect(try RoundTripSerialisationTests.export(second) == exported)
    }

    @Test
    func `1024 peers read, export and read again and 1025 are refused`() throws {
        let exact = Self.head + (0 ..< 1024).map { Self.compactPeer($0) }.joined()
        #expect(try parse(exact).profile.peers.count == 1024)
        try roundTrips(exact)
        #expect(refused(Self.head + (0 ..< 1025).map { Self.compactPeer($0) }.joined()))
        // With the usual blank line, an endpoint and a key per peer the file reaches the line bound first, and says so.
        #expect(refused(Self.head + (0 ..< 1024).map { Self.peer($0) }.joined()))
    }

    @Test
    func `64 DNS servers read and export whole and 65 are refused`() throws {
        func text(_ count: Int) -> String {
            let dns = (0 ..< count).map { "10.77.1.\($0 + 1)" }.joined(separator: ", ")
            return "[Interface]\nPrivateKey = \(Self.key(1))\nAddress = 10.77.0.2/32\nDNS = \(dns)\n" + Self.peer(0)
        }
        try roundTrips(text(64))
        #expect(try parse(text(64)).profile.interface.dns.count == 64)
        #expect(refused(text(65)))
    }

    @Test
    func `4096 allowed ranges read and export whole and 4097 are refused`() throws {
        func text(_ count: Int) -> String {
            let ranges = (0 ..< count).map { "10.\(80 + $0 / 65536).\($0 / 256 % 256).\($0 % 256)/32" }.joined(separator: ", ")
            return Self.head + Self.peer(0, allowed: ranges)
        }
        try roundTrips(text(4096))
        #expect(try parse(text(4096)).profile.peers[0].allowedIPs.count == 4096)
        #expect(refused(text(4097)))
    }

    @Test
    func `4096 lines read and 4097 are refused, and an export is always within the bound`() throws {
        func text(lines: Int) -> String {
            let base = Self.head + Self.peer(0)
            let used = base.split(separator: "\n", omittingEmptySubsequences: false).count - 1
            return base + String(repeating: "# note\n", count: lines - used)
        }
        let exact = text(lines: 4096)
        try roundTrips(exact)
        #expect(refused(text(lines: 4097)))
    }

    @Test
    func `262144 bytes read and 262145 are refused`() throws {
        let base = Self.head + Self.peer(0)
        func padded(_ bytes: Int) -> String {
            let missing = bytes - base.utf8.count
            return base + String(repeating: "#" + String(repeating: "x", count: 4094) + "\n", count: missing / 4096)
                + (missing % 4096 >= 2 ? "#" + String(repeating: "x", count: missing % 4096 - 2) + "\n" : String(
                    repeating: "\n",
                    count: missing % 4096,
                ))
        }
        let exact = padded(262_144)
        #expect(exact.utf8.count == 262_144)
        try roundTrips(exact)
        #expect(refused(padded(262_145)))
    }

    @Test
    func `a 128 character name reads and 129 is refused, counted in characters not bytes`() throws {
        let text = Self.head + Self.peer(0)
        let flag = "\u{1F1EF}\u{1F1F5}"
        let exact = String(repeating: flag, count: 128)
        #expect(exact.count == 128 && exact.utf8.count == 1024)
        #expect(try parse(text, name: exact).profile.name == exact)
        #expect(refused(text, name: exact + "x"))
        #expect(refused(text, name: ""))
        // Combining marks are part of their character: 128 with marks is still 128.
        let accented = String(repeating: "e\u{301}", count: 128)
        #expect(try parse(text, name: accented).profile.name == accented)
    }

    @Test
    func `secrets in every position survive the round trip of a tunnel with several peers`() throws {
        var text = Self.head
        for index in 0 ..< 5 {
            text += "\n[Peer]\nPublicKey = \(Self.publicKey(100 + index))\nPresharedKey = \(Self.key(500 + index))\nAllowedIPs = 10.78.0.\(index)/32\nEndpoint = 192.0.2.1:51820\n"
        }
        let exported = try RoundTripSerialisationTests.export(parse(text))
        #expect(exported.contains(Self.key(1)))
        for index in 0 ..< 5 { #expect(exported.contains(Self.key(500 + index))) }
        #expect(!exported.contains("$WGEX_SECRET"))
    }
}
