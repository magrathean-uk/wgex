// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXNEClient

/// What the client decides and reports comes from what the system says now, and a read that fails never undoes what the
/// system accepted or blocks a stop.
@Suite(.timeLimit(.minutes(1)))
private struct SystemTruthTests {
    private func killSwitch(_ profile: TunnelProfile) -> TunnelProfile {
        var copy = profile
        copy.protection.killSwitch = true
        return copy
    }

    private func record(_ profile: TunnelProfile, _ status: VPNStatus) -> VPNManagerRecord {
        var record = Profiles.record(profile, status)
        record.isEnabled = true; record.isOnDemandEnabled = true
        return record
    }

    @Test(arguments: [VPNStatus.connecting, .disconnecting])
    func `changed protection flags while the tunnel is coming up or going down record an older session and report it`(
        _ status: VPNStatus,
    ) async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [record(profile, status)])
        let client = NEManagerClient(system: system, platform: .iOS)
        #expect(try await client.installProfile(killSwitch(profile)))
        #expect(await system.stored.first?.configuration.ios?.includeAllNetworks == true)
        let calls = await system.calls
        #expect(!calls.contains("stop") && !calls.contains("start"))
        // The session is recorded as older: once the system has the tunnel connected, the next install restarts it.
        await system.emit(profile.id, .connected)
        #expect(try await client.installProfile(killSwitch(profile)) == false)
        #expect(await system.calls.suffix(2) == ["stop", "start"])
        await client.shutdown()
    }

    @Test
    func `an install decides on the status the system reports now, not on an event that is stale`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [record(profile, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        // A late event says connected while the system has the tunnel down.
        await system.replay(profile.id, .connected)
        #expect(await updates.until { isActive($0, profile) } != nil)
        #expect(try await client.installProfile(killSwitch(profile)) == false)
        let calls = await system.calls
        #expect(!calls.contains("stop") && !calls.contains("start"))
        await client.shutdown()
    }

    @Test
    func `a stop still asks the system to stop when the settings cannot be read, and says on-demand may bring it back`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [record(profile, .connected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        #expect(await client.savedTunnels()?.count == 1)
        await system.failLoads(1)
        #expect(try await client.stopTunnel(profile.id) == .onDemandMayRestart)
        let calls = await system.calls
        #expect(calls.contains("stop") && !calls.contains("save"))
        #expect(await system.stored.first?.isOnDemandEnabled == true)
        // Readable again: on-demand is turned off first, and nothing is left to report.
        await system.emit(profile.id, .connected)
        #expect(try await client.stopTunnel(profile.id) == .stopped)
        #expect(await system.stored.first?.isOnDemandEnabled == false)
        await client.shutdown()
    }

    @Test
    func `a stop before the first successful read fails, as the system has no manager to stop, and reports nothing false`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [record(profile, .connected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        await system.failLoads(1)
        await #expect(throws: TunnelError.backendUnavailable) { try await client.stopTunnel(profile.id) }
        #expect(await system.running[profile.id] != nil)
        // The next read finds the tunnel up, and then it can be stopped.
        var updates = Updates(client)
        #expect(await updates.until { isActive($0, profile) } != nil)
        #expect(updates.seen.allSatisfy { if case .stopping = $0.phase { false } else { true } })
        #expect(try await client.stopTunnel(profile.id) == .stopped)
        await client.shutdown()
    }

    @Test
    func `a stop that is not confirmed returns the report to the state the tunnel is in`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [record(profile, .connected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        #expect(await updates.until { isActive($0, profile) } != nil)
        await system.failStop(.timedOut)
        await #expect(throws: TunnelError.timedOut) { try await client.stopTunnel(profile.id) }
        #expect(await updates.until { if case .stopping = $0.phase { true } else { false } } != nil)
        #expect(await updates.until { isActive($0, profile) } != nil)
        await client.shutdown()
    }

    @Test
    func `a server change saved while the tunnel is coming up is reloaded into it once it is connected`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [record(profile, .connecting)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        var edited = profile
        edited.peers[0].endpoint = try Endpoint("192.0.2.9:51820")
        #expect(try await client.installProfile(edited) == false)
        #expect(await system.messages.isEmpty)
        await system.emit(profile.id, .connected)
        #expect(await updates.until { isActive($0, profile) } != nil)
        var spins = 0
        while await system.messages.isEmpty, spins < 10000 {
            spins += 1; await Task.yield()
        }
        #expect(await system.messages == [.reload(profileID: profile.id)])
        #expect(await system.running[profile.id]?.profileRevision == NEManagerClient.profileRevision(edited))
        let calls = await system.calls
        #expect(!calls.contains("stop") && !calls.contains("start"))
        await client.shutdown()
    }

    @Test
    func `a save the system accepted is a success even when reading it back fails, and the next read is fresh`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [record(profile, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        await system.failLoads(3, after: 1)
        #expect(try await client.saveConfiguration(killSwitch(profile)) == false)
        #expect(await system.calls.filter { $0 == "save" }.count == 1)
        #expect(await system.stored.first?.configuration.ios?.includeAllNetworks == true)
        await system.failLoads(0)
        #expect(await client.savedTunnels()?.first?.configuration.ios?.includeAllNetworks == true)
        await client.shutdown()
    }

    @Test
    func `a save after the system changed behind the client keeps the enabled state the system has`() async throws {
        let profile = try GoldenFixture.profile()
        var idle = record(profile, .disconnected)
        idle.isEnabled = false; idle.isOnDemandEnabled = false
        let system = ParitySystem(records: [idle])
        let client = NEManagerClient(system: system, platform: .iOS)
        #expect(await client.savedTunnels()?.first?.isIdle == true)
        // Settings > VPN selects and starts it; the client's copy still says "not enabled".
        await system.changeBehind(profile.id) { $0.isEnabled = true }
        await system.emit(profile.id, .connected, stream: false)
        #expect(try await client.saveConfiguration(killSwitch(profile)))
        #expect(await system.stored.first?.isEnabled == true)
        await client.shutdown()
    }

    @Test
    func `the reconcile reads every saved tunnel and its idle state from one load`() async throws {
        let (first, second) = try Profiles.pair()
        let system = ParitySystem(records: [Profiles.record(first, .connected), Profiles.record(second, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        let tunnels = try #require(await client.savedTunnels())
        #expect(await system.calls.filter { $0 == "load" }.count == 1)
        #expect(Dictionary(uniqueKeysWithValues: tunnels.map { ($0.profileID, $0.isIdle) }) == [first.id: false, second.id: true])
        await system.failLoads(1)
        #expect(await client.savedTunnels() == nil)
        await client.shutdown()
    }

    @Test
    func `a status that arrives while a load is in flight is reported after it`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [record(profile, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        #expect(await updates.until { $0.phase == .idle } != nil)
        // Idle is replayed before the client has loaded anything. A first read subscribes it and leaves priming nothing
        // to read, so the read held below is the one asked for here.
        #expect(await client.savedTunnels()?.first?.isIdle == true)
        await system.holdNextLoad()
        let read = Task { await client.savedTunnels() }
        await system.waitUntilLoadHeld()
        await system.emit(profile.id, .connected)
        await system.releaseLoad()
        #expect(await read.value?.first?.isIdle == true)
        #expect(await updates.until { isActive($0, profile) } != nil)
        #expect(await client.savedTunnels()?.first?.isIdle == false)
        await client.shutdown()
    }

    @Test
    func `a manager that a later load no longer lists is withdrawn from the report, and its late events are ignored`() async throws {
        let (profile, other) = try Profiles.pair()
        let system = ParitySystem(records: [record(profile, .connected), record(other, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        #expect(await updates.until { isActive($0, profile) } != nil)
        // A failed read keeps what was last read.
        await system.failLoads(1)
        #expect(await client.savedTunnels() == nil)
        // Removed outside the app, with no disconnect event.
        try await system.remove(profile.id)
        #expect(await client.savedTunnels()?.map(\.profileID) == [other.id])
        #expect(await updates.until { $0.phase == .idle }?.activeProfileID == nil)
        // A late event of the removed manager is not heard: the next report is the other tunnel's.
        await system.replay(profile.id, .connected)
        await system.emit(other.id, .connecting)
        let next = await updates.until { _ in true }
        #expect(next?.activeProfileID == other.id)
        await client.shutdown()
    }

    @Test
    func `a load that replaces the reported manager moves the report to the one that is up`() async throws {
        let (first, second) = try Profiles.pair()
        let system = ParitySystem(records: [record(first, .connected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        #expect(await updates.until { isActive($0, first) } != nil)
        try await system.remove(first.id)
        try await system.save(record(second, .connected))
        #expect(await client.savedTunnels()?.map(\.profileID) == [second.id])
        #expect(await updates.until { _ in true }.map { isActive($0, second) } == true)
        await client.shutdown()
    }

    @Test
    func `a stop that no notification follows is reported as down`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [record(profile, .connected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        #expect(await updates.until { isActive($0, profile) } != nil)
        // The fake's stop takes the tunnel down and tells the status stream nothing.
        try await client.stop(profile.id)
        #expect(await updates.until { $0.phase == .idle }?.activeProfileID == nil)
        // Stopping it again, while it is idle, shows no stopping state.
        try await client.stop(profile.id)
        var fresh = Updates(client)
        #expect(await fresh.until { _ in true }?.phase == .idle)
        await client.shutdown()
    }

    @Test
    func `a stop of a tunnel that already went down behind the client leaves the report idle`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [record(profile, .connected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        #expect(await updates.until { isActive($0, profile) } != nil)
        await system.emit(profile.id, .disconnected, stream: false)
        try await client.stop(profile.id)
        let next = await updates.until { _ in true }
        #expect(next?.phase == .idle && next?.activeProfileID == nil)
        await client.shutdown()
    }
}
