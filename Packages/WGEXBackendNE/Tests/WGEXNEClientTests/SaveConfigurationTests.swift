// SPDX-License-Identifier: MIT

import Foundation
import NetworkExtension
import Testing
import WGEXCore
@testable import WGEXNEClient

/// The client is the only writer of VPN configurations, and what it writes is built from what the system holds now.
@Suite(.timeLimit(.minutes(1)))
private struct SaveConfigurationTests {
    private func killSwitch(_ profile: TunnelProfile) -> TunnelProfile {
        var copy = profile
        copy.protection.killSwitch = true
        return copy
    }

    private func onDemand() throws -> (TunnelProfile, VPNManagerRecord) {
        var profile = try GoldenFixture.profile()
        profile.onDemand = .wifiOnly(exceptSSIDs: [])
        var record = Profiles.record(profile, .connected)
        record.isEnabled = true; record.isOnDemandEnabled = true
        return (profile, record)
    }

    @Test
    func `a configuration saved while the tunnel runs changes only the configuration and marks the session as older`() async throws {
        let (profile, record) = try onDemand()
        let system = ParitySystem(records: [record])
        let client = NEManagerClient(system: system, platform: .iOS)
        let edited = killSwitch(profile)
        #expect(try await client.saveConfiguration(edited))
        let stored = try #require(await system.stored.first)
        #expect(stored.configuration.ios?.includeAllNetworks == true)
        #expect(stored.isEnabled && stored.isOnDemandEnabled)
        let calls = await system.calls
        #expect(!calls.contains("stop") && !calls.contains("start") && calls.contains("save"))
        #expect(await system.messages.isEmpty)
        // The running session still has what it started with, so the next install restarts it for the flags.
        try await client.install(edited)
        #expect(await system.calls.suffix(2) == ["stop", "start"])
        await client.shutdown()
    }

    @Test
    func `a save while the tunnel is idle is not marked, and saving never creates a configuration`() async throws {
        let (profile, record) = try onDemand()
        var idle = record
        idle.status = .disconnected
        let system = ParitySystem(records: [idle])
        let client = NEManagerClient(system: system, platform: .iOS)
        #expect(try await client.saveConfiguration(killSwitch(profile)) == false)
        let stranger = try Profiles.pair().1
        await #expect(throws: TunnelError.profileNotFound(stranger.id)) { try await client.saveConfiguration(stranger) }
        #expect(await system.stored.count == 1)
        await client.shutdown()
    }

    @Test
    func `a save is validated as an install is`() async throws {
        let (profile, record) = try onDemand()
        let system = ParitySystem(records: [record])
        let client = NEManagerClient(system: system, platform: .iOS)
        var invalid = profile
        invalid.protection.dnsPolicy = .split([])
        await #expect(throws: TunnelError.invalidConfiguration(.invalidProfile)) { try await client.saveConfiguration(invalid) }
        #expect(await system.stored.first == record)
        await client.shutdown()
    }

    @Test
    func `a stop or start after the system changed behind the client never writes back the older configuration`() async throws {
        let (profile, record) = try onDemand()
        let system = ParitySystem(records: [record])
        let client = NEManagerClient(system: system, platform: .iOS)
        try await client.start(profile.id, transport: nil)
        // Settings > VPN, or a save the client did not make, changes the configuration and what is selected.
        let saved = ProtocolConfigurationBuilder.build(killSwitch(profile), platform: .iOS)
        await system.changeBehind(profile.id) { $0.configuration = saved; $0.isEnabled = false }
        try await client.stop(profile.id)
        var stopped = try #require(await system.stored.first)
        #expect(stopped.configuration.ios?.includeAllNetworks == true)
        #expect(stopped.isOnDemandEnabled == false)
        try await client.start(profile.id, transport: nil)
        stopped = try #require(await system.stored.first)
        #expect(stopped.configuration == saved && stopped.isEnabled && stopped.isOnDemandEnabled)
        await client.shutdown()
    }

    @Test
    func `an install and an on-demand follow read the enabled flag the system has now`() async throws {
        let (profile, record) = try onDemand()
        let system = ParitySystem(records: [record])
        let client = NEManagerClient(system: system, platform: .iOS)
        try await client.install(profile)
        // Another VPN is selected in Settings: this configuration is no longer the enabled one.
        await system.changeBehind(profile.id) { $0.isEnabled = false; $0.isOnDemandEnabled = false; $0.status = .disconnected }
        var renamed = profile
        renamed.name = "Renamed"
        try await client.install(renamed)
        #expect(await system.stored.first?.isEnabled == false)
        // Starting from the app selects it again, which a cached "enabled" would have skipped.
        try await client.start(profile.id, transport: nil)
        #expect(await system.stored.first?.isEnabled == true)
        await client.shutdown()
    }

    @Test
    func `the system's own refused-permission error is read as permission denied and others are left alone`() {
        let refused = DisconnectReason.saveFailure(NEVPNError(.configurationReadWriteFailed))
        #expect((refused as? TunnelError) == .permissionDenied)
        let other = DisconnectReason.saveFailure(NEVPNError(.configurationInvalid))
        #expect((other as? NEVPNError)?.code == .configurationInvalid)
    }
}
