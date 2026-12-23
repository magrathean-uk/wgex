// SPDX-License-Identifier: MIT

import Foundation
import NetworkExtension
import Testing
import WGEXCore
import WGEXNEProvider

/// The last step before iOS: the golden settings as the NetworkExtension objects that carry them. The objects are only
/// built here, never applied.
private struct SettingsAdapterTests {
    /// "10.0.0.0/255.0.0.0", as the IPv4 objects write a range.
    private func masked(_ ranges: [IPAddressRange]) -> [String] {
        ranges.map { range in
            let mask = switch range.networkPrefixLength {
            case 0: "0.0.0.0"
            case 4: "240.0.0.0"
            case 8: "255.0.0.0"
            case 12: "255.240.0.0"
            case 16: "255.255.0.0"
            case 24: "255.255.255.0"
            case 32: "255.255.255.255"
            default: "no mask for /\(range.networkPrefixLength)"
            }
            return "\(range.address)/\(mask)"
        }
    }

    private func texts(_ routes: [NEIPv4Route]?) -> [String]? {
        routes?.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }
    }

    private func texts(_ routes: [NEIPv6Route]?) -> [String]? {
        routes?.map { "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength)" }
    }

    @Test(arguments: GoldenFixture.names, [ProfilePlatform.iOS, .tvOS])
    func `every address, route, resolver and the MTU reach the system objects`(_ name: String, _ platform: ProfilePlatform) throws {
        let value = try NESettingsGenerator.generate(GoldenFixture.profile(name), platform: platform, carrier: name == "carrier")
        let settings = NetworkExtensionSettingsAdapter.make(value)
        #expect(settings.tunnelRemoteAddress == value.tunnelRemoteAddress)
        #expect(settings.mtu?.uint16Value == value.mtu)

        #expect((settings.ipv4Settings == nil) == (value.ipv4 == nil))
        if let v4 = value.ipv4, let made = settings.ipv4Settings {
            #expect(zip(made.addresses, made.subnetMasks).map { "\($0)/\($1)" } == masked(v4.addresses))
            #expect(texts(made.includedRoutes) == masked(v4.includedRoutes))
            #expect(texts(made.excludedRoutes) == masked(v4.excludedRoutes))
        }
        #expect((settings.ipv6Settings == nil) == (value.ipv6 == nil))
        if let v6 = value.ipv6, let made = settings.ipv6Settings {
            let addresses = zip(made.addresses, made.networkPrefixLengths).map { "\($0)/\($1)" }
            #expect(addresses == v6.addresses.map(\.stringRepresentation))
            #expect(texts(made.includedRoutes) == v6.includedRoutes.map(\.stringRepresentation))
            #expect(texts(made.excludedRoutes) == v6.excludedRoutes.map(\.stringRepresentation))
        }
        #expect((settings.dnsSettings == nil) == (value.dns == nil))
        if let dns = value.dns, let made = settings.dnsSettings {
            #expect(made.servers == dns.servers)
            #expect(made.searchDomains == dns.searchDomains)
            #expect(made.matchDomains == dns.matchDomains)
            #expect(made.allowFailover == dns.allowFailover)
        }
    }

    /// The goldens above follow the generator; these values are written out, so both ends of the chain are pinned.
    @Test
    func `a full tunnel keeps both default routes and asks the tunnel for every name`() throws {
        let settings = try NetworkExtensionSettingsAdapter.make(NESettingsGenerator.generate(GoldenFixture.profile(), platform: .iOS))
        #expect(settings.ipv4Settings?.addresses == ["10.8.0.2"])
        #expect(settings.ipv4Settings?.subnetMasks == ["255.255.255.0"])
        #expect(texts(settings.ipv4Settings?.includedRoutes) == ["0.0.0.0/0.0.0.0"])
        #expect(texts(settings.ipv4Settings?.excludedRoutes) == [])
        #expect(texts(settings.ipv6Settings?.includedRoutes) == ["::/0"])
        #expect(settings.dnsSettings?.servers == ["10.8.0.1"])
        #expect(settings.dnsSettings?.matchDomains == [""])
        #expect(settings.dnsSettings?.allowFailover == false)
        #expect(settings.mtu == 1280)
    }

    @Test
    func `prefixes that end inside a byte become the right mask`() throws {
        var profile = try GoldenFixture.profile()
        profile.peers[0].allowedIPs = try ["10.0.0.0/9", "172.16.0.0/12", "192.0.2.128/25", "198.51.100.7/32"].map(IPAddressRange.init)
        let settings = try NetworkExtensionSettingsAdapter.make(NESettingsGenerator.generate(profile, platform: .iOS))
        #expect(settings.ipv4Settings?.includedRoutes?.map(\.destinationSubnetMask) == [
            "255.128.0.0", "255.240.0.0", "255.255.255.128", "255.255.255.255",
        ])
    }
}
