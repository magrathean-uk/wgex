// SPDX-License-Identifier: MIT
#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    @testable import WGEXDaemonCore

    /// A dynamic store of made-up entries that counts how often each key is read.
    private final class CountingStore {
        var entries: [String: [String: Any]]
        private(set) var reads: [String: Int] = [:]

        init(_ entries: [String: [String: Any]]) {
            self.entries = entries
        }

        func snapshot(ignoring ownedDNS: Set<String> = []) -> UnderlayServiceReading {
            reads = [:]
            return UnderlayServiceReading.collect(
                keys: { _ in self.entries.keys.filter { $0.hasSuffix("/DNS") } },
                value: { key in
                    self.reads[key, default: 0] += 1
                    return self.entries[key]
                },
                ignoring: ownedDNS,
            )
        }
    }

    private struct UnderlayServiceReadingTests {
        private static let global4 = "State:/Network/Global/IPv4", global6 = "State:/Network/Global/IPv6"

        private static func key(_ service: String, _ entity: String) -> String {
            "State:/Network/Service/\(service)/\(entity)"
        }

        private static func primary(_ service: String, _ interface: String) -> [String: Any] {
            ["PrimaryService": service, "PrimaryInterface": interface, "Router": "fe80::1"]
        }

        private static var entity4: [String: Any] {
            ["InterfaceName": "en0", "Router": "192.0.2.1", "Addresses": ["192.0.2.10"], "SubnetMasks": ["255.255.255.0"]]
        }

        private static var entity6: [String: Any] {
            ["InterfaceName": "en0", "Addresses": ["2001:db8::10"], "Flags": [0], "PrefixLength": [64]]
        }

        private static func shared() -> CountingStore {
            CountingStore([
                global4: primary("A", "en0"), global6: primary("A", "en0"),
                key("A", "IPv4"): entity4, key("A", "IPv6"): entity6,
                key("A", "DNS"): ["ServerAddresses": ["192.0.2.53", "2001:db8::53"]],
            ])
        }

        private static func ranges(_ text: String...) throws -> [IPAddressRange] {
            try text.map { try IPAddressRange($0) }.sorted()
        }

        @Test
        func `one shared service is read once for each family`() throws {
            let store = Self.shared()
            let reading = store.snapshot()
            #expect(store.reads.values.allSatisfy { $0 == 1 })
            #expect(store.reads[Self.key("A", "IPv4")] == 1 && store.reads[Self.key("A", "IPv6")] == 1)
            #expect(reading.ipv4 == [
                "PrimaryService": "A", "PrimaryInterface": "en0", "Router": "192.0.2.1", "Address": "192.0.2.10",
            ])
            #expect(reading.ipv6 == [
                "PrimaryService": "A", "PrimaryInterface": "en0", "Router": "fe80::1", "NATAddress": "2001:db8::10",
            ])
            #expect(try reading.lanSubnets == Self.ranges("192.0.2.0/24", "2001:db8::/64"))
            #expect(reading.resolvers == ["192.0.2.53", "2001:db8::53"])
            #expect(reading.supplementalResolvers.isEmpty)
        }

        @Test
        func `distinct and supplemental services keep their order and scope`() throws {
            let store = CountingStore([
                Self.global4: Self.primary("A", "en0"), Self.global6: Self.primary("B", "en1"),
                Self.key("A", "IPv4"): Self.entity4, Self.key("B", "IPv6"): Self.entity6,
                Self.key("B", "DNS"): ["ServerAddresses": ["2001:db8::53"]],
                Self.key("A", "DNS"): ["ServerAddresses": ["192.0.2.53"]],
                Self.key("C", "IPv4"): ["InterfaceName": "en2"],
                Self.key("C", "DNS"): ["ServerAddresses": ["198.51.100.53"], "SupplementalMatchDomains": ["corp.example"]],
                Self.key("D", "IPv6"): ["InterfaceName": "en3"],
                Self.key("D", "DNS"): ["ServerAddresses": ["203.0.113.53"], "SupplementalMatchDomains": ["lab.example"]],
                Self.key("E", "DNS"): ["ServerAddresses": ["203.0.113.54"]],
                // Both entities, on different links: the IPv4 one names the interface.
                Self.key("F", "IPv4"): ["InterfaceName": "en4"],
                Self.key("F", "IPv6"): ["InterfaceName": "en5"],
                Self.key("F", "DNS"): ["ServerAddresses": ["198.51.100.54"], "SupplementalMatchDomains": ["test.example"]],
                // Owned by the app, so it is neither read nor listed.
                Self.key("G", "IPv4"): ["InterfaceName": "en6"],
                Self.key("G", "DNS"): ["ServerAddresses": ["203.0.113.55"], "SupplementalMatchDomains": ["own.example"]],
            ])
            let reading = store.snapshot(ignoring: [Self.key("G", "DNS")])
            #expect(store.reads[Self.key("G", "DNS")] == nil)
            #expect(store.reads.values.allSatisfy { $0 == 1 })
            #expect(reading.resolvers == ["192.0.2.53", "2001:db8::53"])
            #expect(reading.supplementalResolvers == ["198.51.100.53%en2", "203.0.113.53%en3", "198.51.100.54%en4"])
            #expect(reading.ipv4["Router"] == "192.0.2.1")
            #expect(try reading.lanSubnets == Self.ranges("192.0.2.0/24", "2001:db8::/64"))
        }

        @Test
        func `a missing value is read once and stays missing`() {
            let store = CountingStore([
                Self.global4: Self.primary("A", "en0"), Self.global6: Self.primary("A", "en0"),
                Self.key("A", "DNS"): ["ServerAddresses": ["192.0.2.53"]],
            ])
            let reading = store.snapshot()
            #expect(store.reads[Self.key("A", "IPv4")] == 1 && store.reads[Self.key("A", "IPv6")] == 1)
            #expect(reading.ipv4 == ["PrimaryService": "A", "PrimaryInterface": "en0"])
            #expect(reading.ipv6 == ["PrimaryService": "A", "PrimaryInterface": "en0", "Router": "fe80::1"])
            #expect(reading.lanSubnets.isEmpty)
            #expect(reading.resolvers == ["192.0.2.53"])
        }

        @Test
        func `the next snapshot sees changed values`() throws {
            let store = Self.shared()
            _ = store.snapshot()
            var changed = Self.entity4
            changed["Router"] = "198.51.100.1"
            changed["Addresses"] = ["198.51.100.10"]
            store.entries[Self.key("A", "IPv4")] = changed
            let reading = store.snapshot()
            #expect(reading.ipv4["Router"] == "198.51.100.1")
            #expect(reading.ipv4["Address"] == "198.51.100.10")
            #expect(try reading.lanSubnets == Self.ranges("198.51.100.0/24", "2001:db8::/64"))
        }
    }
#endif
