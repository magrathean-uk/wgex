// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXNEProvider

private struct SettingsGoldenTests {
    @Test
    func `explicit MTU optional DNS split routes and disabled LAN exclusions are preserved`() throws {
        var profile = try GoldenFixture.profile()
        profile.interface.mtu = 1500
        profile.interface.dns = []
        profile.protection.tv.allowLAN = false
        profile.peers[0].allowedIPs = try ["10.9.0.0/16", "fd01::/48"].map(IPAddressRange.init)
        let settings = try NESettingsGenerator.generate(profile, platform: .tvOS)
        #expect(settings.mtu == 1500)
        #expect(settings.dns == nil)
        #expect(settings.ipv4?.excludedRoutes.isEmpty == true)
        #expect(settings.ipv6?.excludedRoutes.isEmpty == true)
        #expect(settings.ipv4?.includedRoutes.map(\.stringRepresentation) == ["10.9.0.0/16"])
        #expect(settings.ipv6?.includedRoutes.map(\.stringRepresentation) == ["fd01::/48"])
        #expect(try NESettingsGenerator.generate(profile, platform: .tvOS, carrier: true).mtu == 1420)
    }

    @Test
    func `routes and exclusions reach the system as their networks`() throws {
        var profile = try GoldenFixture.profile()
        profile.peers[0].allowedIPs = try ["10.8.0.1/24", "fd01::5/48"].map(IPAddressRange.init)
        profile.exclusions = try TunnelExclusions(ranges: [IPAddressRange("203.0.113.77/24")])
        profile.protection.ios = IOSProtection(
            includeAllNetworks: false, excludeLocalNetworks: false, excludeCellularServices: false,
            excludeAPNs: false, excludeDeviceCommunication: false,
        )
        let settings = try NESettingsGenerator.generate(profile, platform: .iOS)
        #expect(settings.ipv4?.includedRoutes.map(\.stringRepresentation) == ["10.8.0.0/24"])
        #expect(settings.ipv6?.includedRoutes.map(\.stringRepresentation) == ["fd01::/48"])
        #expect(settings.ipv4?.excludedRoutes.map(\.stringRepresentation) == ["203.0.113.0/24"])
    }

    @Test
    func `system default DNS installs no tunnel resolver and the other policies keep theirs`() throws {
        var profile = try GoldenFixture.profile()
        profile.protection.dnsPolicy = .systemDefault
        #expect(try NESettingsGenerator.generate(profile, platform: .iOS).dns == nil)
        profile.protection.dnsPolicy = .tunnelAll
        #expect(try NESettingsGenerator.generate(profile, platform: .iOS).dns?.matchDomains == [""])
        profile.protection.dnsPolicy = .split(["internal.test"])
        #expect(try NESettingsGenerator.generate(profile, platform: .iOS).dns?.matchDomains == ["internal.test"])
    }

    @Test(arguments: GoldenFixture.names)
    func `RT19 network settings match bytes on both platforms`(_ name: String) throws {
        for platform in [ProfilePlatform.iOS, .tvOS] {
            let value = try NESettingsGenerator.generate(GoldenFixture.profile(name), platform: platform, carrier: name == "carrier")
            let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            let suffix = platform == .iOS ? "ios" : "tvos"
            let url = try #require(Bundle.module.url(forResource: "\(name)-\(suffix)", withExtension: "json", subdirectory: "Goldens"))
            #expect(try encoder.encode(value) == Data(contentsOf: url))
        }
    }
}
