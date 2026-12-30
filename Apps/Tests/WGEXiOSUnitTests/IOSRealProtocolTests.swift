// SPDX-License-Identifier: MIT

import NetworkExtension
import Testing
import WGEXCore
import WGEXNEClient

/// The step from the saved protection to the system's own `NETunnelProviderProtocol`. Its flags exist only on iOS, so a package
/// test on the Mac cannot see them. The object is built and read here, never saved, and no tunnel starts.
@MainActor
private struct IOSRealProtocolTests {
    private func proto(_ protection: ProtectionPolicy) throws -> NETunnelProviderProtocol {
        var profile = TunnelProfile(name: "Home")
        profile.protection = protection
        return try NetworkExtensionManagerSystem.makeProtocol(ProtocolConfigurationBuilder.build(
            profile, platform: .iOS, identifiers: BuildIdentifiers(base: "test.wgex", team: "TEST"),
        ))
    }

    /// Every flag alone, all of them and two mixtures. The local network is left out only while Force all traffic is off.
    @Test(arguments: [0, 1, 2, 4, 8, 16, 31, 21, 10])
    func `every saved flag reaches the system's protocol on its own`(_ pattern: Int) throws {
        let forcesAll = pattern & 1 != 0
        let proto = try proto(ProtectionPolicy(ios: IOSProtection(
            includeAllNetworks: forcesAll, excludeLocalNetworks: pattern & 2 != 0,
            excludeCellularServices: pattern & 4 != 0, excludeAPNs: pattern & 8 != 0,
            excludeDeviceCommunication: pattern & 16 != 0,
        ), ipv6Policy: .tunnel))
        #expect(proto.providerBundleIdentifier == "test.wgex.tunnel")
        #expect(proto.includeAllNetworks == forcesAll)
        #expect(proto.excludeLocalNetworks == (pattern & 2 != 0 && !forcesAll))
        #expect(proto.excludeCellularServices == (pattern & 4 != 0))
        #expect(proto.excludeAPNs == (pattern & 8 != 0))
        #expect(proto.excludeDeviceCommunication == (pattern & 16 != 0))
    }

    /// The cellular interface type exists only on iOS, so the package's Mac test cannot see it either.
    @Test
    func `a cellular-only rule reaches the system as a cellular connect and a disconnect elsewhere`() {
        var profile = TunnelProfile(name: "Home")
        profile.onDemand = .iosInterfaces(.cellularOnly)
        let made = NetworkExtensionManagerSystem.makeRules(ProtocolConfigurationBuilder.build(
            profile, platform: .iOS, identifiers: BuildIdentifiers(base: "test.wgex", team: "TEST"),
        ).onDemandRules)
        #expect(made.map(\.action) == [.connect, .disconnect])
        #expect(made.map(\.interfaceTypeMatch) == [.cellular, .any])
        #expect(made.allSatisfy { $0.ssidMatch == nil })
    }

    @Test(arguments: [(false, false), (true, false), (false, true)])
    func `the kill switch and lockdown force all traffic in the system's protocol`(killSwitch: Bool, lockdown: Bool) throws {
        let proto = try proto(ProtectionPolicy(ipv6Policy: .tunnel, killSwitch: killSwitch, alwaysOnLockdown: lockdown))
        #expect(proto.includeAllNetworks == (killSwitch || lockdown))
        #expect(proto.excludeLocalNetworks == !(killSwitch || lockdown))
        #expect(proto.excludeCellularServices && proto.excludeAPNs && proto.excludeDeviceCommunication)
    }
}
