// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXNEProvider

/// Owner decision 20 Dec 2026: a full IPv4-only tunnel drops IPv6 while connected, kill switch on or off.
private struct IPv6BlockSettingsTests {
    private func v4Only(_ allowed: [String] = ["0.0.0.0/0"]) throws -> TunnelProfile {
        var profile = try GoldenFixture.profile()
        profile.interface.addresses = try ["10.8.0.2/32"].map(IPAddressRange.init)
        profile.peers[0].allowedIPs = try allowed.map(IPAddressRange.init)
        profile.protection.ipv6Policy = .tunnel
        return profile
    }

    @Test(arguments: [ProfilePlatform.iOS, .tvOS], [false, true])
    func `a full IPv4-only tunnel routes all IPv6 into the tunnel to be dropped`(platform: ProfilePlatform, killSwitch: Bool) throws {
        var profile = try v4Only()
        profile.protection.killSwitch = killSwitch
        let settings = try NESettingsGenerator.generate(profile, platform: platform)
        #expect(settings.ipv6?.includedRoutes.map(\.stringRepresentation) == ["::/0"])
        #expect(settings.ipv6?.addresses.count == 1)
        #expect(settings.ipv4?.includedRoutes.map(\.stringRepresentation) == ["0.0.0.0/0"])
    }

    @Test
    func `an explicit allow-outside choice keeps IPv6 out of the tunnel`() throws {
        var profile = try v4Only()
        profile.protection.ipv6Policy = .allowOutside
        #expect(try NESettingsGenerator.generate(profile, platform: .iOS).ipv6 == nil)
    }

    @Test
    func `a split IPv4 tunnel and a tunnel with IPv6 are not changed`() throws {
        let split = try v4Only(["10.0.0.0/8"])
        #expect(split.effectiveIPv6Policy == .tunnel)
        #expect(try NESettingsGenerator.generate(split, platform: .iOS).ipv6 == nil)
        var dual = try GoldenFixture.profile()
        dual.protection.ipv6Policy = .tunnel
        #expect(dual.effectiveIPv6Policy == .tunnel)
        #expect(try NESettingsGenerator.generate(dual, platform: .iOS).ipv6?.addresses.map(\.stringRepresentation) == ["fd00::2/64"])
    }

    /// S4: an IPv6 address with only 0.0.0.0/0 routed leaked IPv6 on iOS: the route is added next to the real address.
    @Test(arguments: [ProfilePlatform.iOS, .tvOS], [false, true])
    func `a dual-address tunnel that routes only IPv4 still routes IPv6 into the tunnel`(
        platform: ProfilePlatform,
        killSwitch: Bool,
    ) throws {
        var profile = try v4Only()
        profile.interface.addresses = try ["10.8.0.2/32", "fd00::2/128"].map(IPAddressRange.init)
        profile.protection.killSwitch = killSwitch
        let settings = try NESettingsGenerator.generate(profile, platform: platform)
        #expect(settings.ipv6?.addresses.map(\.stringRepresentation) == ["fd00::2/128"])
        #expect(settings.ipv6?.includedRoutes.map(\.stringRepresentation) == ["::/0"])
    }

    /// S7: with the kill switch on NE runs `includeAllNetworks`, which ignores excluded routes; the generator and the status
    /// must treat the effective flags, not the stored ones.
    @Test
    func `the kill switch makes the generator drop exclusions and report them as ignored`() throws {
        var profile = try v4Only()
        profile.exclusions = try TunnelExclusions(entries: ["203.0.113.0/24"])
        profile.protection.ios.includeAllNetworks = false
        profile.protection.killSwitch = false
        #expect(NESettingsGenerator.appliesExclusions(profile, platform: .iOS))
        profile.protection.killSwitch = true
        #expect(!NESettingsGenerator.appliesExclusions(profile, platform: .iOS))
        #expect(try NESettingsGenerator.generate(profile, platform: .iOS).ipv4?.excludedRoutes.isEmpty == true)
        #expect(NESettingsGenerator.ignored(profile, platform: .iOS).forceAll == ["203.0.113.0/24"])
        // The stored flags stay what the user chose.
        #expect(profile.protection.ios.includeAllNetworks == false)
        #expect(profile.protection.effectiveIOS.includeAllNetworks)
        #expect(profile.protection.effectiveIOS.excludeLocalNetworks == false)
    }
}
