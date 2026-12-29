// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXNEClient

/// A save that fails is tried once more. What Settings or another process changed in between is read first and is not undone.
@Suite(.timeLimit(.minutes(1)))
private struct SaveRetryTests {
    private enum Operation: CaseIterable, Sendable { case save, install, stop, follow, start }

    private func armed() throws -> (TunnelProfile, VPNManagerRecord) {
        var profile = try GoldenFixture.profile()
        profile.onDemand = .wifiOnly(exceptSSIDs: [])
        var record = Profiles.record(profile, .disconnected)
        record.isEnabled = true; record.isOnDemandEnabled = true
        return (profile, record)
    }

    private func edited(_ profile: TunnelProfile) -> TunnelProfile {
        var copy = profile
        copy.name = "Edited"; copy.protection.killSwitch = true
        return copy
    }

    /// The configuration another writer saved: neither the stored one nor `edited`.
    private func foreign(_ profile: TunnelProfile) -> ProtocolConfiguration {
        var copy = profile
        copy.onDemand = .off
        return ProtocolConfigurationBuilder.build(copy, platform: .iOS)
    }

    private func run(_ operation: Operation, _ profile: TunnelProfile, on client: NEManagerClient) async throws {
        switch operation {
        case .save: _ = try await client.saveConfiguration(edited(profile))
        case .install: try await client.install(edited(profile))
        case .stop: try await client.stop(profile.id)
        // Its rules are stored, so a manager that is not armed is one to arm.
        case .follow: _ = try await client.followOnDemandRules(profile.id)
        case .start: try await client.start(profile.id, transport: nil)
        }
    }

    @Test(arguments: [Operation.save, .install])
    private func `an edit does not select a VPN again that was deselected during its first save`(_ operation: Operation) async throws {
        let (profile, record) = try armed()
        let system = ParitySystem(records: [record])
        let client = NEManagerClient(system: system, platform: .iOS)
        await system.failNextSave { $0[0].isEnabled = false; $0[0].isOnDemandEnabled = false }
        try await run(operation, profile, on: client)
        let stored = try #require(await system.stored.first)
        #expect(!stored.isEnabled && !stored.isOnDemandEnabled)
        #expect(stored.name == "Edited" && stored.configuration.ios?.includeAllNetworks == true)
        #expect(await system.calls.filter { $0 == "save" }.count == 2)
        await client.shutdown()
    }

    @Test(arguments: Operation.allCases)
    private func `a configuration deleted during the first save is not created again`(_ operation: Operation) async throws {
        var (profile, record) = try armed()
        if operation == .follow || operation == .start { record.isOnDemandEnabled = false }
        let system = ParitySystem(records: [record])
        let client = NEManagerClient(system: system, platform: .iOS)
        await system.failNextSave { $0 = [] }
        await #expect(throws: TunnelError.profileNotFound(profile.id)) { try await run(operation, profile, on: client) }
        #expect(await system.stored.isEmpty)
        #expect(await system.calls.filter { $0 == "save" }.count == 1)
        await client.shutdown()
    }

    @Test
    func `turning on-demand off keeps a configuration saved elsewhere during the first save`() async throws {
        let (profile, record) = try armed()
        let system = ParitySystem(records: [record])
        let client = NEManagerClient(system: system, platform: .iOS)
        let saved = foreign(profile)
        await system.failNextSave { $0[0].configuration = saved; $0[0].name = "Elsewhere" }
        try await client.stop(profile.id)
        let stored = try #require(await system.stored.first)
        #expect(stored.configuration == saved && stored.name == "Elsewhere" && !stored.isOnDemandEnabled)
        await client.shutdown()
    }

    @Test(arguments: [Operation.save, .install])
    private func `an edit does not overwrite a configuration saved elsewhere during its first save`(_ operation: Operation) async throws {
        let (profile, record) = try armed()
        let system = ParitySystem(records: [record])
        let client = NEManagerClient(system: system, platform: .iOS)
        let saved = foreign(profile)
        await system.failNextSave { $0[0].configuration = saved }
        await #expect(throws: TunnelError.revisionConflict) { try await run(operation, profile, on: client) }
        #expect(await system.stored.map(\.configuration) == [saved])
        // Asked again, the edit is built on what is there now.
        try await run(operation, profile, on: client)
        #expect(await system.stored.first?.name == "Edited")
        await client.shutdown()
    }

    @Test
    func `a save that was reported as failed but had landed is repeated without a conflict`() async throws {
        let (profile, record) = try armed()
        let system = ParitySystem(records: [record])
        let client = NEManagerClient(system: system, platform: .iOS)
        let new = edited(profile)
        let landed = ProtocolConfigurationBuilder.build(new, platform: .iOS), revision = NEManagerClient.profileRevision(new)
        await system.failNextSave { $0[0].configuration = landed; $0[0].name = new.name; $0[0].profileRevision = revision }
        try await client.saveConfiguration(new)
        #expect(await system.stored.map(\.configuration) == [landed])
        await client.shutdown()
    }

    @Test
    func `arming the rules does not select a VPN again that was deselected during the first save`() async throws {
        var (profile, record) = try armed()
        record.isOnDemandEnabled = false
        let system = ParitySystem(records: [record])
        let client = NEManagerClient(system: system, platform: .iOS)
        await system.failNextSave { $0[0].isEnabled = false }
        #expect(try await client.followOnDemandRules(profile.id) == .waitsForStart)
        #expect(await system.stored.map(\.isEnabled) == [false])
        // Asked again later, with nothing changed in between, it is selected as before.
        #expect(try await client.followOnDemandRules(profile.id) == .followed)
        #expect(await system.stored.map(\.isEnabled) == [true])
        await client.shutdown()
    }

    /// `.profileNotFound` and `.revisionConflict` of an install mean that nothing was saved, so the app leaves the system alone.
    @Test(arguments: [TunnelError.profileNotFound(UUID()), .revisionConflict])
    func `a provider that refuses the saved edit is not taken for a save that did not happen`(_ answer: TunnelError) async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [Profiles.record(profile, .connected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        await system.script(reload: .reply(.error(answer)))
        var changed = profile
        changed.peers[0].persistentKeepalive = 17
        await #expect(throws: TunnelError.backendUnavailable) { try await client.install(changed) }
        #expect(await system.stored.map(\.profileRevision) == [NEManagerClient.profileRevision(changed)])
        await client.shutdown()
    }

    @Test
    func `rules wait when another tunnel was armed during the first save`() async throws {
        let (first, second) = try Profiles.pair()
        var profile = first
        profile.onDemand = .wifiOnly(exceptSSIDs: [])
        var record = Profiles.record(profile, .disconnected), other = Profiles.record(second, .disconnected)
        record.isEnabled = false; record.isOnDemandEnabled = false
        other.isEnabled = false; other.isOnDemandEnabled = false
        let system = ParitySystem(records: [record, other])
        let client = NEManagerClient(system: system, platform: .iOS)
        await system.failNextSave { $0[1].isEnabled = true; $0[1].isOnDemandEnabled = true }
        #expect(try await client.followOnDemandRules(profile.id) == .waitsForStart)
        #expect(await system.stored.first { $0.configuration.profileID == profile.id }?.isEnabled == false)
        await client.shutdown()
    }
}
