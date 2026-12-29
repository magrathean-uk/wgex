// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore

private struct HookClassifierTests {
    struct Vector: Sendable {
        let text: String
        let category: HookCategory
        let proposals: [NativeSettingProposal]
        var tool: String?
        var phase = HookPhase.postUp
    }

    static let vectors: [Vector] = [
        Vector(
            text: "resolvectl dns %i 10.77.0.1 10.77.0.53",
            category: .convertible,
            proposals: [.dnsServers(["10.77.0.1", "10.77.0.53"])],
        ),
        Vector(text: "resolvectl domain %i corp.example", category: .convertible, proposals: [.searchDomains(["corp.example"])]),
        Vector(
            text: "echo \"nameserver 10.77.0.1\" | resolvconf -a %i -m 0 -x",
            category: .convertible,
            proposals: [.dnsServers(["10.77.0.1"])],
        ),
        Vector(text: "networksetup -setdnsservers Wi-Fi 10.77.0.1", category: .convertible, proposals: [.dnsServers(["10.77.0.1"])]),
        Vector(text: "ip route add 10.88.0.0/16 dev %i", category: .convertible, proposals: [.route("10.88.0.0/16")]),
        Vector(text: "ip -6 route add fd77:88::/48 dev %i", category: .convertible, proposals: [.route("fd77:88::/48")]),
        Vector(text: "route add -net 10.88.0.0/16 -interface %i", category: .convertible, proposals: [.route("10.88.0.0/16")]),
        Vector(
            text: "resolvectl dns %i 10.77.0.1; ip route add 10.88.0.0/16 dev %i",
            category: .convertible,
            proposals: [.dnsServers(["10.77.0.1"]), .route("10.88.0.0/16")],
        ),
        Vector(text: "resolvconf -d %i", category: .convertible, proposals: [], phase: .postDown),
        Vector(text: "ip route del 10.88.0.0/16 dev %i", category: .convertible, proposals: [], phase: .preDown),
        // When the tunnel stops, a line that sets DNS or a route puts back what was there: nothing for the tunnel to keep.
        Vector(text: "networksetup -setdnsservers Wi-Fi 192.168.1.1", category: .convertible, proposals: [], phase: .postDown),
        Vector(text: "ip route add 10.88.0.0/16 dev %i", category: .convertible, proposals: [], phase: .preDown),
        // When it starts, a deletion narrows what the tunnel carries, and no setting replaces that.
        Vector(text: "ip route del 10.88.0.0/16 dev %i", category: .linuxOnly, proposals: [], tool: "ip"),
        Vector(text: "route delete -net 10.88.0.0/16", category: .notConvertible, proposals: [], phase: .preUp),
        Vector(text: "networksetup -setdnsservers Wi-Fi empty", category: .notConvertible, proposals: []),
        Vector(text: "iptables -A FORWARD -i %i -j ACCEPT", category: .linuxOnly, proposals: [], tool: "iptables"),
        Vector(text: "ip6tables -t nat -A POSTROUTING -j MASQUERADE", category: .linuxOnly, proposals: [], tool: "ip6tables"),
        Vector(text: "nft add rule inet filter forward accept", category: .linuxOnly, proposals: [], tool: "nft"),
        Vector(text: "sysctl -w net.ipv4.ip_forward=1", category: .linuxOnly, proposals: [], tool: "sysctl"),
        Vector(text: "wg set %i peer abc allowed-ips 10.0.0.0/8", category: .linuxOnly, proposals: [], tool: "wg set"),
        Vector(text: "sudo /usr/sbin/iptables -A INPUT -j DROP", category: .linuxOnly, proposals: [], tool: "iptables"),
        Vector(text: "ip rule add fwmark 51820 table 51820", category: .linuxOnly, proposals: [], tool: "ip"),
        Vector(text: "wg-quick down wg-other", category: .linuxOnly, proposals: [], tool: "wg-quick"),
        // A convertible command mixed with a Linux-only one is not convertible.
        Vector(text: "iptables -A FORWARD -j ACCEPT; resolvectl dns %i 10.77.0.1", category: .linuxOnly, proposals: [], tool: "iptables"),
        // Route via a gateway or another interface is not the tunnel's own route.
        Vector(text: "ip route add 10.88.0.0/16 via 192.0.2.1", category: .linuxOnly, proposals: [], tool: "ip"),
        Vector(text: "echo started > /tmp/wgex-fixture.log", category: .notConvertible, proposals: []),
        Vector(text: "curl -fsS https://example.test/up", category: .notConvertible, proposals: []),
        Vector(text: "/usr/local/bin/notify-admin --tunnel %i", category: .notConvertible, proposals: []),
        Vector(text: "resolvectl dns %i $(cat /tmp/dns)", category: .linuxOnly, proposals: [], tool: "resolvectl"),
        Vector(text: "networksetup -setwebproxy Wi-Fi 192.0.2.1 8080", category: .notConvertible, proposals: []),
        Vector(text: "networksetup -setdnsservers Wi-Fi not-an-address", category: .notConvertible, proposals: []),
    ]

    @Test(arguments: vectors)
    func `classifies each hook line`(vector: Vector) {
        let result = HookClassifier.classify(vector.text, phase: vector.phase)
        #expect(result.category == vector.category)
        #expect(result.proposals == vector.proposals)
        #expect(result.tool == vector.tool)
    }

    /// Lines over the 4,096 bytes that are taken apart for conversion.
    static let longVectors: [Vector] = [
        Vector(
            text: "iptables -A FORWARD -s " + Array(repeating: "192.0.2.1", count: 500).joined(separator: ",") + " -j ACCEPT",
            category: .linuxOnly, proposals: [], tool: "iptables",
        ),
        // The cut falls inside the quotes.
        Vector(
            text: "sudo iptables -A FORWARD -m comment --comment \"" + String(repeating: "x", count: 5000) + "\" -j ACCEPT",
            category: .linuxOnly, proposals: [], tool: "iptables",
        ),
        Vector(
            text: "echo up; ip6tables -A FORWARD -s " + Array(repeating: "2001:db8::1", count: 500).joined(separator: ","),
            category: .linuxOnly, proposals: [], tool: "ip6tables",
        ),
        Vector(
            text: "networksetup -setdnsservers Wi-Fi" + String(repeating: " 10.77.0.1", count: 500),
            category: .notConvertible, proposals: [],
        ),
        // The cut falls after the "ip" of "ipconfig", which is not the Linux tool.
        Vector(
            text: "echo " + String(repeating: "x", count: 4088) + ";ipconfig getifaddr en0",
            category: .notConvertible, proposals: [],
        ),
    ]

    @Test(arguments: longVectors)
    func `a line too long to convert still names its Linux-only tool`(vector: Vector) {
        #expect(vector.text.utf8.count > 4096)
        let result = HookClassifier.classify(vector.text, phase: vector.phase)
        #expect(result.category == vector.category)
        #expect(result.proposals == vector.proposals)
        #expect(result.tool == vector.tool)
    }

    @Test
    func `classification is attached to the diagnostic with plain English advice`() throws {
        let interface = "PostUp = resolvectl dns %i 10.77.0.1\nPostUp = iptables -A FORWARD -j ACCEPT\nPostUp = notify-admin"
        let parsed = try parseWgQuick(Array(CodecFixtures.minimal(interface: interface).utf8))
        let hooks = parsed.diagnostics.filter { $0.code == .ignoredHook }
        #expect(hooks.map { $0.hook?.category } == [.convertible, .linuxOnly, .notConvertible])
        #expect(hooks[0].hook?.proposals == [.dnsServers(["10.77.0.1"])])
        #expect(hooks[0].message.contains("10.77.0.1"))
        #expect(hooks[1].message.contains("iptables") && hooks[1].message.contains("macOS"))
        #expect(hooks[2].message.contains("did not run it"))
        #expect(hooks.allSatisfy { $0.severity == .warning && $0.line != nil && !$0.message.contains("Apple") })
        // Diagnostics carry no command text.
        #expect(!hooks[2].message.contains("notify-admin"))
    }

    @Test
    func `consent hash is stable, order-aware and changes with the text`() throws {
        let a = try parseWgQuick(Array(CodecFixtures.minimal(interface: "PostUp = one\nPreDown = two").utf8)).profile
        let b = try parseWgQuick(Array(CodecFixtures.minimal(interface: "PreDown = two\nPostUp = one").utf8)).profile
        let c = try parseWgQuick(Array(CodecFixtures.minimal(interface: "PostUp = one\nPreDown = twp").utf8)).profile
        let none = try parseWgQuick(Array(CodecFixtures.minimal().utf8)).profile
        let hash = try #require(a.hooksConsentHash)
        #expect(hash.count == 64 && hash.allSatisfy { $0.isHexDigit })
        #expect(a.hooksConsentHash == b.hooksConsentHash) // directive order across phases does not matter
        #expect(a.hooksConsentHash != c.hooksConsentHash)
        #expect(none.hooksConsentHash == nil)
        // Survives encoding and an imported copy.
        let decoded = try JSONDecoder().decode(TunnelProfile.self, from: JSONEncoder().encode(a))
        #expect(decoded.hooksConsentHash == hash)
        #expect(a.importedCopy(id: UUID(), macOptions: a.macOptions).hooksConsentHash == hash)
    }

    @Test
    func `documents without hooks or the no-routes flag still decode`() throws {
        let profile = try parseWgQuick(Array(CodecFixtures.minimal().utf8)).profile
        var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(profile)) as? [String: Any])
        object["hooks"] = nil
        var interface = try #require(object["interface"] as? [String: Any])
        interface["installsNoRoutes"] = nil
        object["interface"] = interface
        let decoded = try JSONDecoder().decode(TunnelProfile.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(decoded.hooks.isEmpty)
        #expect(!decoded.interface.installsNoRoutes)
    }
}

private struct HookConversionTests {
    private func profile(_ lines: [String]) throws -> TunnelProfile {
        let interface = lines.map { "PostUp = \($0)" }.joined(separator: "\n")
        return try parseWgQuick(Array(CodecFixtures.minimal(interface: interface).utf8)).profile
    }

    @Test
    func `convert applies the native settings, removes only convertible lines and runs nothing`() throws {
        let original = try profile([
            "resolvectl dns %i 10.77.0.1", "ip route add 10.88.0.0/16 dev %i", "iptables -A FORWARD -j ACCEPT", "touch /tmp/wgex-never",
        ])
        #expect(original.hooks.count == 4)
        let (converted, count, notes) = original.convertingHooks()
        #expect(count == 2 && notes.isEmpty)
        #expect(converted.interface.dns.map(\.stringRepresentation) == ["10.77.0.1"])
        #expect(converted.peers[0].allowedIPs.map(\.stringRepresentation).contains("10.88.0.0/16"))
        #expect(converted.hooks.map(\.text) == ["iptables -A FORWARD -j ACCEPT", "touch /tmp/wgex-never"])
        // The remaining hooks changed, so their consent pin changed with them.
        #expect(converted.hooksConsentHash != original.hooksConsentHash)
    }

    @Test(arguments: [
        ("PostUp = resolvectl dns %i 10.77.0.1", ConfigDiagnostic.Code.missingDNS),
        ("DNS = 198.51.100.53\nPostUp = ip route add 198.51.100.53/32 dev %i", .dnsOutsideAllowedIPs),
    ])
    func `the review drops a DNS warning that Convert has settled`(interface: String, code: ConfigDiagnostic.Code) throws {
        let parsed = try parseWgQuick(Array(CodecFixtures.minimal(interface: interface).utf8))
        func codes(_ profile: TunnelProfile) -> [ConfigDiagnostic.Code] {
            ImportRules.evaluate(
                profile: profile, name: profile.name, sourceDiagnostics: parsed.diagnostics, existing: [], replacing: nil,
            ).diagnostics.map(\.code)
        }
        #expect(codes(parsed.profile).contains(code))
        #expect(!codes(parsed.profile.convertingHooks().profile).contains(code))
    }

    @Test
    func `a line that restores DNS when the tunnel stops never becomes a tunnel resolver, whatever was stored`() throws {
        let interface = "PostUp = networksetup -setdnsservers Wi-Fi 10.77.0.1\nPostDown = networksetup -setdnsservers Wi-Fi 192.168.1.1"
        var original = try parseWgQuick(Array(CodecFixtures.minimal(interface: interface).utf8)).profile
        // As an earlier version classified and saved it.
        original.hooks[1].classification = HookClassification(category: .convertible, proposals: [.dnsServers(["192.168.1.1"])])
        let converted = original.convertingHooks().profile
        #expect(converted.interface.dns.map(\.stringRepresentation) == ["10.77.0.1"])
        #expect(converted.hooks.isEmpty)
    }

    @Test
    func `with several servers a route no server covers stays a hook line and says why`() throws {
        let interface = "PostUp = ip route add 10.88.0.0/16 dev %i\nPostUp = ip route add 10.99.1.0/24 dev %i"
        let peer = try "[Peer]\nPublicKey = \(CodecFixtures.key("client2.pub"))\nAllowedIPs = 10.99.0.0/16"
        let original = try parseWgQuick(Array(CodecFixtures.minimal(interface: interface, peer: peer).utf8)).profile
        let (converted, count, notes) = original.convertingHooks()
        // The covered one belongs to the server that covers it, and needs a route of its own there.
        #expect(converted.peers[0] == original.peers[0])
        #expect(converted.peers[1].allowedIPs.map(\.stringRepresentation) == ["10.99.0.0/16", "10.99.1.0/24"])
        #expect(count == 1 && converted.hooks.map(\.text) == ["ip route add 10.88.0.0/16 dev %i"])
        #expect(notes.map(\.line) == [original.hooks[0].line])
        #expect(notes.allSatisfy { $0.severity == .warning && $0.message.contains("which server") })
    }

    @Test
    func `with several servers a route goes to the one with the narrowest range around it`() throws {
        let peer = try "[Peer]\nPublicKey = \(CodecFixtures.key("client2.pub"))\nAllowedIPs = 10.99.0.0/16, 10.99.7.0/24"
        let interface = "PostUp = ip route add 10.99.7.128/25 dev %i\nPostUp = ip route add 10.99.7.0/24 dev %i"
        var original = try parseWgQuick(Array(CodecFixtures.minimal(interface: interface, peer: peer).utf8)).profile
        original.peers[0].allowedIPs = try ["10.0.0.0/8"].map(IPAddressRange.init)
        let (converted, count, notes) = original.convertingHooks()
        #expect(converted.peers[0] == original.peers[0])
        #expect(converted.peers[1].allowedIPs.map(\.stringRepresentation) == ["10.99.0.0/16", "10.99.7.0/24", "10.99.7.128/25"])
        #expect(count == 2 && notes.isEmpty && converted.hooks.isEmpty)
    }

    @Test
    func `with Table off a route line is not converted, because no route would be installed`() throws {
        let interface = "Table = off\nPostUp = ip route add 10.77.0.0/24 dev %i"
        let original = try parseWgQuick(Array(CodecFixtures.minimal(interface: interface).utf8)).profile
        let (converted, count, notes) = original.convertingHooks()
        #expect(count == 0 && notes.count == 1)
        #expect(converted.hooks.map(\.text) == original.hooks.map(\.text))
    }

    @Test
    func `a clean-up line stays while a start line with the same tool stays, and only then`() throws {
        let start = "networksetup -setdnsservers Wi-Fi 10.77.0.1 && route add -net 10.88.0.0/16 -interface %i"
        let stop = "networksetup -setdnsservers Wi-Fi empty && route delete -net 10.88.0.0/16"
        let interface = """
        Table = off
        PostUp = resolvectl dns %i 10.77.0.1
        PostUp = \(start)
        PostDown = \(stop)
        PostDown = resolvectl revert %i
        """
        let original = try parseWgQuick(Array(CodecFixtures.minimal(interface: interface).utf8)).profile
        let (converted, count, notes) = original.convertingHooks()
        // Run anyway would set the DNS servers of the network service, so the line that empties them has to run too.
        #expect(converted.hooks.map(\.text) == [start, stop])
        #expect(count == 2 && notes.count == 1)
        #expect(converted.interface.dns.map(\.stringRepresentation) == ["10.77.0.1"])

        let unrelated = "PostUp = iptables -A FORWARD -j ACCEPT\nPostDown = ip route del 10.88.0.0/16"
        let other = try parseWgQuick(Array(CodecFixtures.minimal(interface: unrelated).utf8)).profile.convertingHooks()
        #expect(other.converted == 1 && other.profile.hooks.map(\.text) == ["iptables -A FORWARD -j ACCEPT"])
    }
}
