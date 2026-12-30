// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore

private struct OfficialWireGuardDetectorTests {
    private func scan(
        _ fixture: String, show: [String: String] = [:], ignoring: Set<String> = [],
    ) throws -> MigrationVPNScan {
        var list = try ScutilNCParser.parseList(ScutilFixture.text(fixture))
        list.services = list.services.map { $0.applying(show: show[$0.name]) }
        return OfficialWireGuardDetector.scan(list, ignoredBundleIDs: ignoring)
    }

    @Test
    func `a connected official tunnel is active`() throws {
        let result = try scan("nc-list-official-connected")
        #expect(result.verdict == .tunnelActive)
        #expect(result.activeOfficial.map(\.name) == ["home-split"])
    }

    @Test
    func `down tunnels with on-demand armed are armed`() throws {
        let armed = try ScutilFixture.text("nc-show-ondemand-armed")
        let off = try ScutilFixture.text("nc-show-ondemand-off")
        let result = try scan(
            "nc-list-official-disconnected", show: ["home-full": off, "home-split": armed],
        )
        #expect(result.verdict == .onDemandArmed)
        #expect(result.armedOfficial.map(\.name) == ["home-split"])
    }

    @Test
    func `down tunnels with on-demand off are clear`() throws {
        let off = try ScutilFixture.text("nc-show-ondemand-off")
        let result = try scan("nc-list-official-disconnected", show: ["home-full": off, "home-split": off])
        #expect(result.verdict == .clear)
    }

    @Test
    func `unreadable on-demand state is never clear`() throws {
        #expect(try scan("nc-list-official-disconnected").verdict == .unverified)
        #expect(try scan("nc-list-official-disconnected").unverifiedOfficial.count == 2)
    }

    @Test
    func `active outranks armed, and armed outranks unverified`() throws {
        let armed = try ScutilFixture.text("nc-show-ondemand-armed")
        let off = try ScutilFixture.text("nc-show-ondemand-off")
        let result = try scan("nc-list-official-connected", show: ["home-full": armed, "home-split": off])
        #expect(result.verdict == .tunnelActive)
        #expect(result.armedOfficial.map(\.name) == ["home-full"])
        // Both down: one is known to be armed, and the other cannot be read.
        let mixed = try scan("nc-list-official-disconnected", show: ["home-split": armed])
        #expect(mixed.activeOfficial.isEmpty)
        #expect(mixed.armedOfficial.map(\.name) == ["home-split"])
        #expect(mixed.unverifiedOfficial.map(\.name) == ["home-full"])
        #expect(mixed.verdict == .onDemandArmed)
    }

    @Test
    func `no official service is clear, but an unparsed list is not`() throws {
        #expect(try scan("nc-list-empty").verdict == .clear)
        #expect(try scan("nc-list-unexpected-format", show: ["home-full": ScutilFixture.text("nc-show-ondemand-off")])
            .verdict == .unverified)
    }

    @Test
    func `look-alike bundle ids are not official`() throws {
        let result = try scan("nc-list-mixed-vendors")
        #expect(result.verdict == .clear)
        #expect(result.activeOfficial.isEmpty && result.unverifiedOfficial.isEmpty)
    }

    @Test
    func `other connected or connecting VPNs are reported and ignorable`() throws {
        let result = try scan("nc-list-mixed-vendors")
        #expect(result.otherActiveVPNs.map(\.name) == ["Other VPN", "Other retrying"])
        let filtered = try scan("nc-list-mixed-vendors", ignoring: ["com.example.othervpn"])
        #expect(filtered.otherActiveVPNs.map(\.name) == ["Other retrying"])
        #expect(try scan("nc-list-official-connected").otherActiveVPNs.isEmpty)
    }

    @Test
    func `the list app id, the list tag or the show provider id identifies the official app`() {
        let provider = OfficialWireGuardIdentity.macProviderBundleID
        let appOnly = NCService(id: "x", name: "a", kind: .vpn, isEnabled: true, state: .disconnected, appBundleID: "com.wireguard.macos")
        let providerOnly = NCService(id: "y", name: "b", kind: .vpn, isEnabled: true, state: .disconnected, providerBundleID: provider)
        let tagOnly = NCService(id: "z", name: "c", kind: .vpn, isEnabled: true, state: .disconnected, listTag: "com.wireguard.macos")
        #expect(OfficialWireGuardIdentity.isOfficialMac(appOnly))
        #expect(OfficialWireGuardIdentity.isOfficialMac(providerOnly))
        #expect(OfficialWireGuardIdentity.isOfficialMac(tagOnly)) // lead decision N1: the list tag is an identity signal too
    }

    @Test
    func `identity constants are the official ids`() {
        #expect(OfficialWireGuardIdentity.macAppBundleID == "com.wireguard.macos")
        #expect(OfficialWireGuardIdentity.macProviderBundleID == "com.wireguard.macos.network-extension")
    }

    private func service(
        _ state: NCConnectionState, app: String? = nil, tag: String? = nil, provider: String? = nil, kind: NCService.Kind = .vpn,
    ) -> NCService {
        NCService(
            id: UUID().uuidString, name: "svc", kind: kind, isEnabled: true, state: state,
            appBundleID: app, listTag: tag, providerBundleID: provider, onDemand: .off,
        )
    }

    @Test
    func `the list tag alone names the official app`() {
        let tagged = service(.connected, tag: "com.wireguard.macos")
        #expect(OfficialWireGuardIdentity.isOfficialMac(tagged))
        #expect(!OfficialWireGuardIdentity.isOfficialMac(service(.connected, tag: "com.wireguard.macos.lookalike")))
        let result = OfficialWireGuardDetector.scan(NCList(services: [tagged], unrecognisedLineCount: 0))
        #expect(result.verdict == .tunnelActive)
    }

    @Test
    func `a VPN no signal names is unverified, never another vendor and never clear`() {
        for state in [NCConnectionState.connected, .connecting, .disconnected] {
            let result = OfficialWireGuardDetector.scan(NCList(services: [service(state)], unrecognisedLineCount: 0))
            #expect(result.verdict == .unverified, "\(state)")
            #expect(result.otherActiveVPNs.isEmpty)
            #expect(result.unverifiedOfficial.count == 1)
        }
        // Named by another vendor, or not a VPN-kind service: identified, so not in doubt.
        let other = service(.connected, app: "com.example.othervpn")
        #expect(OfficialWireGuardDetector.scan(NCList(services: [other], unrecognisedLineCount: 0)).verdict == .clear)
        let ipsec = service(.connected, kind: .ipsec)
        #expect(OfficialWireGuardDetector.scan(NCList(services: [ipsec], unrecognisedLineCount: 0)).verdict == .clear)
    }
}
