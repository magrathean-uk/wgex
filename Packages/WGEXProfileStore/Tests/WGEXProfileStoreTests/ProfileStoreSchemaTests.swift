// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXProfileStore

private struct ProfileStoreSchemaTests {
    @Test
    func `document versions distinguish envelope and journal`() {
        #expect(ProfileStoreSchema.profileDocumentVersion == 4)
        #expect(ProfileStoreSchema.journalVersion == 1)
    }

    /// An older build ignores a key it does not know and writes the tunnel back without it, so a stored key needs a new version.
    /// When this fails: raise `ProfileDocument.currentSchemaVersion`, add a migration and a frozen document of the version
    /// before, and only then change `storedKeys`.
    @Test
    func `a stored key is added or renamed only with a new document version`() throws {
        var found = Set<String>()
        for onDemand: OnDemandPolicy in [
            .always(exceptSSIDs: ["a"]), .interfaces(.wifiOrEthernet(.onlySSIDs(["a"]))),
            .iosInterfaces(.wifiOrCellular(.exceptSSIDs(["a"]))),
        ] {
            let data = try ProfileDocument(profile: Self.everySetting(onDemand)).encoded()
            try Self.collectKeys(JSONSerialization.jsonObject(with: data), path: "", into: &found)
        }
        #expect(found.sorted() == Self.storedKeys.sorted())
        #expect(ProfileDocument.currentSchemaVersion == 4, "storedKeys belongs to version 4")
    }

    /// A tunnel with every optional setting present, so that every key is written.
    private static func everySetting(_ onDemand: OnDemandPolicy) throws -> TunnelProfile {
        let key = try PublicKey(base64: Data(repeating: 9, count: 32).base64EncodedString())
        let hook = HookLine(
            phase: .postUp, text: "sysctl -a", line: 3,
            classification: HookClassification(category: .linuxOnly, proposals: [.route("10.77.0.0/24")], tool: "sysctl"),
        )
        return try TunnelProfile(
            name: "Every setting",
            interface: InterfaceConfiguration(
                addresses: [IPAddressRange("10.77.0.2/32")], listenPort: 51820, mtu: 1380, dns: [DNSServer("10.77.0.1")],
                searchDomains: ["corp.example"], publicKey: key, installsNoRoutes: true,
            ),
            peers: [PeerConfiguration(
                publicKey: key, hasPresharedKey: true, allowedIPs: [IPAddressRange("10.77.0.0/24")],
                endpoint: Endpoint("vpn.example.test:51820"), persistentKeepalive: 25,
            )],
            secrets: SecretReferences(privateKey: .daemonStore(id: UUID()), presharedKeys: [key: .keychain(persistentRef: Data([1]))]),
            protection: ProtectionPolicy(
                dnsPolicy: .split(["corp.example"]), ipv6Policy: .tunnel, killSwitch: true, alwaysOnLockdown: true,
            ),
            onDemand: onDemand,
            exclusions: TunnelExclusions(entries: ["192.0.2.0/24", "files.example", "1911/tcp"]),
            original: OriginalText(text: "# kept", sha256OfOriginal: Data()),
            hooks: [hook],
        )
    }

    private static func collectKeys(_ value: Any, path: String, into found: inout Set<String>) throws {
        if let list = value as? [Any] {
            for item in list {
                try collectKeys(item, path: path, into: &found)
            }
        }
        guard let object = value as? [String: Any] else { return }
        for (key, child) in object {
            // The names in this map are public keys, not settings.
            let name = path.hasSuffix(".presharedKeys") ? "*" : key
            let next = path.isEmpty ? name : path + "." + name
            found.insert(next)
            try collectKeys(child, path: next, into: &found)
        }
    }

    private static let storedKeys = [
        "profile",
        "profile.createdAt",
        "profile.exclusions",
        "profile.exclusions.hostNames",
        "profile.exclusions.ports",
        "profile.exclusions.ports.lower",
        "profile.exclusions.ports.transport",
        "profile.exclusions.ports.upper",
        "profile.exclusions.ranges",
        "profile.hooks",
        "profile.hooks.classification",
        "profile.hooks.classification.category",
        "profile.hooks.classification.proposals",
        "profile.hooks.classification.proposals.route",
        "profile.hooks.classification.proposals.route._0",
        "profile.hooks.classification.tool",
        "profile.hooks.line",
        "profile.hooks.phase",
        "profile.hooks.retained",
        "profile.hooks.text",
        "profile.id",
        "profile.interface",
        "profile.interface.addresses",
        "profile.interface.dns",
        "profile.interface.installsNoRoutes",
        "profile.interface.listenPort",
        "profile.interface.mtu",
        "profile.interface.publicKey",
        "profile.interface.searchDomains",
        "profile.macOptions",
        "profile.macOptions.autoConnectAtLogin",
        "profile.macOptions.startBeforeLogin",
        "profile.name",
        "profile.onDemand",
        "profile.onDemand.always",
        "profile.onDemand.always.exceptSSIDs",
        "profile.onDemand.interfaces",
        "profile.onDemand.interfaces._0",
        "profile.onDemand.interfaces._0.wifiOrEthernet",
        "profile.onDemand.interfaces._0.wifiOrEthernet._0",
        "profile.onDemand.interfaces._0.wifiOrEthernet._0.onlySSIDs",
        "profile.onDemand.interfaces._0.wifiOrEthernet._0.onlySSIDs._0",
        "profile.onDemand.iosInterfaces",
        "profile.onDemand.iosInterfaces._0",
        "profile.onDemand.iosInterfaces._0.wifiOrCellular",
        "profile.onDemand.iosInterfaces._0.wifiOrCellular._0",
        "profile.onDemand.iosInterfaces._0.wifiOrCellular._0.exceptSSIDs",
        "profile.onDemand.iosInterfaces._0.wifiOrCellular._0.exceptSSIDs._0",
        "profile.original",
        "profile.original.text",
        "profile.peers",
        "profile.peers.allowedIPs",
        "profile.peers.endpoint",
        "profile.peers.endpoint.host",
        "profile.peers.endpoint.port",
        "profile.peers.hasPresharedKey",
        "profile.peers.persistentKeepalive",
        "profile.peers.publicKey",
        "profile.protection",
        "profile.protection.alwaysOnLockdown",
        "profile.protection.dnsPolicy",
        "profile.protection.dnsPolicy.split",
        "profile.protection.dnsPolicy.split._0",
        "profile.protection.ios",
        "profile.protection.ios.excludeAPNs",
        "profile.protection.ios.excludeCellularServices",
        "profile.protection.ios.excludeDeviceCommunication",
        "profile.protection.ios.excludeLocalNetworks",
        "profile.protection.ios.includeAllNetworks",
        "profile.protection.ipv6Policy",
        "profile.protection.killSwitch",
        "profile.protection.tv",
        "profile.protection.tv.allowLAN",
        "profile.protection.tv.enforceRoutes",
        "profile.schemaVersion",
        "profile.secrets",
        "profile.secrets.carrierCredentials",
        "profile.secrets.presharedKeys",
        "profile.secrets.presharedKeys.*",
        "profile.secrets.presharedKeys.*.keychain",
        "profile.secrets.presharedKeys.*.keychain.persistentRef",
        "profile.secrets.privateKey",
        "profile.secrets.privateKey.daemonStore",
        "profile.secrets.privateKey.daemonStore.id",
        "profile.transport",
        "profile.transport.candidates",
        "profile.transport.candidates.id",
        "profile.transport.candidates.name",
        "profile.transport.candidates.spec",
        "profile.transport.candidates.spec.udp",
        "profile.transport.selection",
        "profile.transport.selection.automatic",
        "profile.transport.selection.automatic._0",
        "profile.transport.selection.automatic._0.automaticFailback",
        "profile.transport.selection.automatic._0.failedEpisodeBackoff",
        "profile.transport.selection.automatic._0.order",
        "profile.transport.selection.automatic._0.recoveryWindow",
        "profile.transport.selection.automatic._0.unhealthyWindows",
        "profile.updatedAt",
        "schemaVersion",
    ]
}
