// SPDX-License-Identifier: MIT

import Foundation
import Testing
@testable import WGEXCore

/// B3 (lead decision): a profile document saved before the kill switch existed keeps today's behaviour; only a new tunnel
/// starts with the kill switch off. And S4: "IPv4-only" is decided by AllowedIPs.
private struct KillSwitchMigrationTests {
    /// A pre-change `protection` object: no `killSwitch` and no `alwaysOnLockdown` key.
    private static let legacy = """
    {"ios":{"includeAllNetworks":false,"excludeLocalNetworks":true,"excludeCellularServices":true,"excludeAPNs":true,\
    "excludeDeviceCommunication":true},"tv":{"enforceRoutes":true,"allowLAN":true},"dnsPolicy":{"tunnelAll":{}},\
    "ipv6Policy":"blockOutside"}
    """

    @Test
    func `a document saved before the kill switch existed decodes with today's platform behaviour`() throws {
        let decoded = try JSONDecoder().decode(ProtectionPolicy.self, from: Data(Self.legacy.utf8))
        #expect(decoded.alwaysOnLockdown == false)
        #expect(decoded.killSwitch == ProtectionPolicy.legacyKillSwitch)
        #if os(macOS)
            // The Mac always blocked outside the tunnel: an existing profile keeps the kill switch on.
            #expect(decoded.killSwitch)
            #expect(decoded.killSwitchInForce)
        #else
            // iPhone, iPad and Apple TV never blocked: the migration must not switch Force all traffic on.
            #expect(decoded.killSwitch == false)
            #expect(decoded.effectiveIOS.includeAllNetworks == false)
        #endif
    }

    @Test
    func `a new tunnel starts with the kill switch and lockdown off, and that survives a round trip`() throws {
        let fresh = TunnelProfile(name: "New")
        #expect(fresh.protection.killSwitch == false)
        #expect(fresh.protection.alwaysOnLockdown == false)
        let data = try JSONEncoder().encode(fresh.protection)
        let text = String(decoding: data, as: UTF8.self)
        // Written explicitly: an absent key would decode as the legacy value and silently turn it on.
        #expect(text.contains("\"killSwitch\":false"))
        #expect(!text.contains("alwaysOnLockdown"))
        let decoded = try JSONDecoder().decode(ProtectionPolicy.self, from: data)
        #expect(decoded.killSwitch == false)
        #expect(decoded == fresh.protection)
    }

    @Test
    func `an explicit kill switch and lockdown survive a round trip`() throws {
        var policy = ProtectionPolicy(ipv6Policy: .tunnel, killSwitch: true, alwaysOnLockdown: true)
        var decoded = try JSONDecoder().decode(ProtectionPolicy.self, from: JSONEncoder().encode(policy))
        #expect(decoded == policy)
        policy.killSwitch = false; policy.alwaysOnLockdown = false
        decoded = try JSONDecoder().decode(ProtectionPolicy.self, from: JSONEncoder().encode(policy))
        #expect(decoded == policy)
    }

    @Test
    func `an old whole profile document migrates through TunnelProfile`() throws {
        var profile = TunnelProfile(name: "Old")
        profile.protection.killSwitch = false
        var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(profile)) as? [String: Any])
        var protection = try #require(object["protection"] as? [String: Any])
        protection.removeValue(forKey: "killSwitch")
        object["protection"] = protection
        let old = try JSONSerialization.data(withJSONObject: object)
        let decoded = try JSONDecoder().decode(TunnelProfile.self, from: old)
        #expect(decoded.protection.killSwitch == ProtectionPolicy.legacyKillSwitch)
    }

    @Test
    func `IPv4-only is decided by AllowedIPs whatever addresses exist`() throws {
        var profile = TunnelProfile(name: "Dual address")
        profile.interface.addresses = try [IPAddressRange("10.0.0.2/32"), IPAddressRange("fd00::2/128")]
        profile.peers = try [PeerConfiguration(
            publicKey: PublicKey(rawValue: Data(repeating: 2, count: 32)), allowedIPs: [IPAddressRange("0.0.0.0/0")],
        )]
        profile.protection.ipv6Policy = .tunnel
        #expect(profile.isIPv4OnlyFullTunnel)
        #expect(profile.effectiveIPv6Policy == .blockOutside)
        #expect(profile.routesIPv6DefaultIntoTunnel)
        profile.peers[0].allowedIPs.append(try IPAddressRange("::/0"))
        #expect(!profile.isIPv4OnlyFullTunnel)
        #expect(profile.effectiveIPv6Policy == .tunnel)
        #expect(!profile.routesIPv6DefaultIntoTunnel)
    }

    /// A profile received from another device (pairing, a file) never switches on the receiver's Force all traffic.
    @Test
    func `a received profile drops the sender's kill switch and lockdown and keeps everything else`() throws {
        var sent = TunnelProfile(name: "From a Mac")
        sent.protection.killSwitch = true
        sent.protection.alwaysOnLockdown = true
        sent.protection.ipv6Policy = .blockOutside
        sent.protection.ios.excludeLocalNetworks = true
        #expect(sent.protection.effectiveIOS.includeAllNetworks)
        let received = sent.droppingSenderProtection()
        #expect(!received.protection.killSwitch && !received.protection.alwaysOnLockdown && !received.protection.killSwitchInForce)
        #expect(!received.protection.effectiveIOS.includeAllNetworks)
        #expect(received.protection.effectiveIOS.excludeLocalNetworks)
        #expect(received.protection.ipv6Policy == .blockOutside)
        #expect(received.id == sent.id && received.name == sent.name)
    }
}
