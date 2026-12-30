// SPDX-License-Identifier: MIT

import Foundation
import NetworkExtension
import Testing
import WGEXCore
import WGEXNEClient

/// The compiled rules as the NetworkExtension objects that carry them. The objects are only built here, never saved.
@MainActor
private struct OnDemandRuleTests {
    private func rules(_ profile: TunnelProfile) -> [NEOnDemandRule] {
        let value = ProtocolConfigurationBuilder.build(
            profile, platform: .iOS, identifiers: BuildIdentifiers(base: "test.wgex", team: "TEST"),
        )
        return NetworkExtensionManagerSystem.makeRules(value.onDemandRules)
    }

    @Test
    func `always-on lockdown connects on every interface, whatever the on-demand option says`() throws {
        var profile = try GoldenFixture.profile()
        profile.protection.alwaysOnLockdown = true
        let made = rules(profile)
        #expect(made.map(\.action) == [.connect])
        #expect(made.map(\.interfaceTypeMatch) == [.any])
        #if !os(tvOS)
            #expect(made.allSatisfy { $0.ssidMatch == nil })
        #endif
    }

    #if !os(tvOS)
        @Test
        func `a cellular-only rule connects on cellular, or on any interface where there is none`() throws {
            var profile = try GoldenFixture.profile()
            profile.onDemand = .iosInterfaces(.cellularOnly)
            let made = rules(profile)
            #expect(made.map(\.action) == [.connect, .disconnect])
            #if os(iOS)
                #expect(made.map(\.interfaceTypeMatch) == [.cellular, .any])
            #else
                #expect(made.map(\.interfaceTypeMatch) == [.any, .any])
            #endif
            #expect(made.allSatisfy { $0.ssidMatch == nil })
        }

        @Test
        func `each rule keeps its order, action, interface and network names`() throws {
            var profile = try GoldenFixture.profile()
            profile.onDemand = .iosInterfaces(.wifiOnly(.exceptSSIDs(["Z", "A"])))
            let compiled = ProtocolConfigurationBuilder.build(
                profile, platform: .iOS, identifiers: BuildIdentifiers(base: "test.wgex", team: "TEST"),
            ).onDemandRules
            let made = rules(profile)
            #expect(made.count == compiled.count && made.count > 1)
            for (rule, value) in zip(made, compiled) {
                #expect(rule.action == (value.action == .connect ? .connect : .disconnect))
                #expect(rule.ssidMatch == (value.ssids.isEmpty ? nil : value.ssids))
                switch value.interface {
                case .any: #expect(rule.interfaceTypeMatch == .any)
                case .wifi: #expect(rule.interfaceTypeMatch == .wiFi)
                case .cellular:
                    #if os(iOS)
                        #expect(rule.interfaceTypeMatch == .cellular)
                    #else
                        #expect(rule.interfaceTypeMatch == .any)
                    #endif
                }
            }
            #expect(made.first { $0.ssidMatch != nil }?.action == .disconnect)
            #expect(made.first { $0.ssidMatch != nil }?.ssidMatch == ["A", "Z"])
        }
    #endif
}
