// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXNEClient

/// Owner decisions of 20 Dec 2026: kill switch off by default; on, the local network is blocked too; always-on lockdown.
private struct KillSwitchProtocolTests {
    private static let identifiers = BuildIdentifiers(base: "test.wgex", team: "TEST")

    private func build(_ profile: TunnelProfile, _ platform: ProfilePlatform = .iOS) -> ProtocolConfiguration {
        ProtocolConfigurationBuilder.build(profile, platform: platform, identifiers: Self.identifiers)
    }

    private static func summary(_ configuration: ProtocolConfiguration) -> [String] {
        configuration.onDemandRules
            .map { "\($0.action.rawValue) \($0.interface.rawValue)" + ($0.ssids.isEmpty ? "" : " " + $0.ssids.joined(separator: ",")) }
    }

    @Test
    func `a new profile has the kill switch and lockdown off and applies no force-all flags`() throws {
        let profile = try GoldenFixture.profile()
        #expect(profile.protection.killSwitch == false)
        #expect(profile.protection.alwaysOnLockdown == false)
        let flags = try #require(build(profile).ios)
        #expect(flags.includeAllNetworks == false)
        #expect(flags.excludeLocalNetworks == true)
    }

    @Test
    func `kill switch on turns on includeAllNetworks and blocks the local network`() throws {
        var profile = try GoldenFixture.profile()
        profile.protection.killSwitch = true
        let flags = try #require(build(profile).ios)
        #expect(flags.includeAllNetworks)
        #expect(flags.excludeLocalNetworks == false)
        // The other three exclusions keep their stored values.
        #expect(flags.excludeCellularServices && flags.excludeAPNs && flags.excludeDeviceCommunication)
    }

    @Test
    func `the older force all traffic flag also blocks the local network`() throws {
        var profile = try GoldenFixture.profile()
        profile.protection.ios.includeAllNetworks = true
        #expect(profile.protection.ios.excludeLocalNetworks)
        #expect(try #require(build(profile).ios).excludeLocalNetworks == false)
    }

    @Test
    func `tvOS is unchanged by the kill switch`() throws {
        var profile = try GoldenFixture.profile()
        let before = build(profile, .tvOS)
        profile.protection.killSwitch = true
        #expect(build(profile, .tvOS) == before)
        #expect(before.ios == nil)
        #expect(before.enforceRoutes == true)
    }

    @Test
    func `lockdown on iOS forces includeAllNetworks and a single connect-on-any-interface rule`() throws {
        var profile = try GoldenFixture.profile()
        profile.onDemand = .off
        profile.protection.alwaysOnLockdown = true
        let configuration = build(profile)
        let flags = try #require(configuration.ios)
        #expect(flags.includeAllNetworks)
        #expect(flags.excludeLocalNetworks == false)
        #expect(Self.summary(configuration) == ["connect any"])
    }

    @Test
    func `lockdown ignores an on-demand option that would leave interfaces uncovered`() throws {
        var profile = try GoldenFixture.profile()
        profile.onDemand = .wifiOnly(exceptSSIDs: ["Home"])
        #expect(build(profile).onDemandRules.count == 3)
        profile.protection.alwaysOnLockdown = true
        #expect(Self.summary(build(profile)) == ["connect any"])
    }

    @Test
    func `the kill switch is always written so an explicit off survives, and lockdown only while on`() throws {
        let profile = try GoldenFixture.profile()
        let text = try String(decoding: JSONEncoder().encode(profile.protection), as: UTF8.self)
        #expect(text.contains("\"killSwitch\":false") && !text.contains("alwaysOnLockdown"))
        #expect(try JSONDecoder().decode(ProtectionPolicy.self, from: Data(text.utf8)) == profile.protection)
        var on = profile.protection
        on.killSwitch = true; on.alwaysOnLockdown = true
        let round = try JSONDecoder().decode(ProtectionPolicy.self, from: JSONEncoder().encode(on))
        #expect(round.killSwitch && round.alwaysOnLockdown)
    }
}
