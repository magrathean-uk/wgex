// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXNEClient

/// One enabled VPN configuration at a time, a refused permission prompt, and why a start failed.
@Suite(.timeLimit(.minutes(1)))
private struct EnablementAndFailureTests {
    @Test
    func `installing another tunnel leaves the running one enabled and running`() async throws {
        let (first, second) = try Profiles.pair()
        let system = ParitySystem(records: [Profiles.record(first, .connected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        try await client.install(second)
        var edited = first
        edited.name = "Renamed"
        try await client.install(edited)
        let stored = await system.stored
        #expect(stored.first { $0.id == first.id }?.isEnabled == true)
        #expect(stored.first { $0.id == second.id }?.isEnabled == false)
        #expect(await system.running[first.id] != nil)
        await client.shutdown()
    }

    @Test
    func `installing never enables a manager that was off, and starting enables it`() async throws {
        let (first, _) = try Profiles.pair()
        var off = Profiles.record(first, .disconnected)
        off.isEnabled = false
        let system = ParitySystem(records: [off])
        let client = NEManagerClient(system: system, platform: .iOS)
        var edited = first
        edited.name = "Renamed"
        try await client.install(edited)
        #expect(await system.stored.first?.isEnabled == false)
        try await client.start(first.id, transport: nil)
        #expect(await system.stored.first?.isEnabled == true)
        await client.shutdown()
    }

    @Test
    func `turning on-demand on enables the manager, and turning it off leaves it as it was`() async throws {
        var (profile, _) = try Profiles.pair()
        profile.onDemand = .wifiOnly(exceptSSIDs: [])
        let system = ParitySystem()
        let client = NEManagerClient(system: system, platform: .iOS)
        try await client.install(profile)
        #expect(await system.stored.first?.isEnabled == false)
        try await client.followOnDemandRules(profile.id)
        #expect(await system.stored.first?.isEnabled == true)
        #expect(await system.stored.first?.isOnDemandEnabled == true)
        var off = profile
        off.onDemand = .off
        try await client.install(off)
        try await client.followOnDemandRules(off.id)
        #expect(await system.stored.first?.isOnDemandEnabled == false)
        #expect(await system.stored.first?.configuration.onDemandRules.isEmpty == true)
        #expect(await system.stored.first?.isEnabled == true)
        // Somebody else disables the manager before the empty rules are followed: it stays disabled.
        try await client.install(profile)
        try await client.followOnDemandRules(profile.id)
        try await client.install(off)
        let manager = try #require(await system.stored.first?.id)
        await system.changeBehind(manager) { $0.isEnabled = false }
        try await client.followOnDemandRules(off.id)
        #expect(await system.stored.first?.isOnDemandEnabled == false)
        #expect(await system.stored.first?.isEnabled == false)
        await client.shutdown()
    }

    @Test(arguments: [VPNStatus.connected, .disconnected])
    func `on-demand turned on for an idle tunnel never switches off one that is up or armed, and its next start arms it`(
        _ other: VPNStatus,
    ) async throws {
        var (first, second) = try Profiles.pair()
        first.onDemand = .wifiOnly(exceptSSIDs: []); second.onDemand = first.onDemand
        // The first tunnel is the enabled one: up, or idle with its own rules armed.
        var inUse = Profiles.record(first, other)
        inUse.isOnDemandEnabled = other == .disconnected
        var idle = Profiles.record(second, .disconnected)
        idle.isEnabled = false
        let system = ParitySystem(records: [inUse, idle])
        let client = NEManagerClient(system: system, platform: .iOS)
        #expect(try await client.followOnDemandRules(second.id) == .waitsForStart)
        #expect(await system.stored.first { $0.id == second.id }?.isEnabled == false)
        #expect(await system.stored.first { $0.id == first.id }?.isEnabled == true)
        try await client.start(second.id, transport: nil)
        let started = try #require(await system.stored.first { $0.id == second.id })
        #expect(started.isEnabled && started.isOnDemandEnabled)
        await client.shutdown()
    }

    @Test
    func `a refused permission prompt is not asked again and is reported as permission denied`() async throws {
        let (profile, _) = try Profiles.pair()
        let system = ParitySystem()
        await system.failSaves(2, with: .permissionDenied)
        let client = NEManagerClient(system: system, platform: .iOS)
        await #expect(throws: TunnelError.permissionDenied) { try await client.install(profile) }
        #expect(await system.calls.filter { $0 == "save" }.count == 1)
        // The next attempt is the person's own and gets its own prompt.
        await system.failSaves(0)
        try await client.install(profile)
        #expect(await system.stored.count == 1)
        await client.shutdown()
    }

    @Test
    func `a start the system refuses leaves the report idle, not at connecting`() async throws {
        let (first, _) = try Profiles.pair()
        let system = ParitySystem(records: [Profiles.record(first, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        await system.failStart(.backendUnavailable)
        await #expect(throws: TunnelError.backendUnavailable) { try await client.start(first.id, transport: nil) }
        // No status change comes from the system for a start it refused; the report must still end at idle.
        let coming = await updates.until { if case .preparing = $0.phase { true } else { false } }
        #expect(coming != nil)
        let last = await updates.until { $0.phase == .idle }
        #expect(last?.phase == .idle)
        await client.shutdown()
    }

    @Test
    func `any other failed save is still tried once more`() async throws {
        let (profile, _) = try Profiles.pair()
        let system = ParitySystem()
        await system.failSaves(1)
        let client = NEManagerClient(system: system, platform: .iOS)
        try await client.install(profile)
        #expect(await system.calls.filter { $0 == "save" }.count == 2)
        await client.shutdown()
    }

    @Test
    func `a tunnel that goes from connecting to disconnected reports why, and a stop reports nothing`() async throws {
        let (first, _) = try Profiles.pair()
        let system = ParitySystem(records: [Profiles.record(first, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        await system.scriptDisconnectReason(.secretsUnavailable)
        await system.emit(first.id, .connecting)
        await system.emit(first.id, .disconnected)
        let failed = await updates.until { if case .failed = $0.phase { true } else { false } }
        #expect(failed?.phase == .failed(.secretsUnavailable, blockedByPolicy: false, needsSecrets: true))
        #expect(failed?.activeProfileID == nil)
        // A tunnel that ran and was stopped has no error to show.
        await system.scriptDisconnectReason(nil)
        await system.emit(first.id, .connecting)
        await system.emit(first.id, .connected)
        await system.emit(first.id, .disconnecting)
        await system.emit(first.id, .disconnected)
        let idle = await updates.until { $0.phase == .idle }
        #expect(idle != nil)
        await client.shutdown()
    }

    /// The adapter reports every manager again on each load, also while the reason is still being looked up.
    @Test
    func `the reason for a failed start survives a repeated idle status and is told once`() async throws {
        let (first, _) = try Profiles.pair()
        let system = ParitySystem(records: [Profiles.record(first, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        await system.scriptDisconnectReason(.secretsUnavailable)
        await system.holdNextReason()
        await system.emit(first.id, .connecting)
        await system.emit(first.id, .disconnected)
        await system.waitUntilReasonHeld()
        let idle = await updates.until { $0.phase == .idle }
        #expect(idle != nil)
        await repeatIdle(first.id, on: system, seenBy: client)
        await system.releaseReason()
        let failed = await updates.until { isFailed($0) }
        #expect(failed?.phase == .failed(.secretsUnavailable, blockedByPolicy: false, needsSecrets: true))
        // Repeated once more after the answer, idle asks nothing again and takes nothing back.
        await repeatIdle(first.id, on: system, seenBy: client)
        var tail = Updates(client)
        let current = await tail.until { _ in true }
        #expect(current.map { isFailed($0) } == true)
        #expect(current?.recentEvents.count { $0.kind == .failed(.secretsUnavailable) } == 1)
        await client.shutdown()
    }

    @Test(arguments: [true, false])
    func `a reason that comes after a newer start is dropped even when that start ends idle too`(systemReports: Bool) async throws {
        let (first, _) = try Profiles.pair()
        let system = ParitySystem(records: [Profiles.record(first, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        await system.scriptDisconnectReason(.timedOut)
        await system.holdNextReason()
        await system.emit(first.id, .connecting)
        await system.emit(first.id, .disconnected)
        await system.waitUntilReasonHeld()
        await system.scriptDisconnectReason(nil)
        if systemReports {
            try await client.start(first.id, transport: nil)
            await system.emit(first.id, .connecting)
            await system.emit(first.id, .disconnected)
        } else {
            // Refused at once: the system never reports a change, and the client itself ends the report at idle.
            await system.failStart(.backendUnavailable)
            await #expect(throws: TunnelError.backendUnavailable) { try await client.start(first.id, transport: nil) }
        }
        let coming = await updates.until { if case .preparing = $0.phase { true } else { false } }
        #expect(coming != nil)
        let idle = await updates.until { $0.phase == .idle }
        #expect(idle != nil)
        await system.releaseReason()
        for _ in 0 ..< 200 {
            await Task.yield()
        }
        var tail = Updates(client)
        let current = await tail.until { _ in true }
        #expect(current?.phase == .idle)
        #expect(current?.recentEvents.contains { $0.kind == .failed(.timedOut) } == false)
        await client.shutdown()
    }

    /// Refused, so that the tunnel stays as it was and only the request itself can end the earlier attempt.
    @Test(arguments: [true, false])
    func `a reason that comes after a stop or a removal was asked for is dropped`(removes: Bool) async throws {
        let (first, _) = try Profiles.pair()
        let system = ParitySystem(records: [Profiles.record(first, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        await system.scriptDisconnectReason(.timedOut)
        await system.holdNextReason()
        await system.emit(first.id, .connecting)
        await system.emit(first.id, .disconnected)
        await system.waitUntilReasonHeld()
        let idle = await updates.until { $0.phase == .idle }
        #expect(idle != nil)
        if removes {
            await system.failRemove(.backendUnavailable)
            await #expect(throws: TunnelError.backendUnavailable) { try await client.remove(first.id, purgeSecrets: false) }
        } else {
            await system.failStop(.backendUnavailable)
            await #expect(throws: TunnelError.backendUnavailable) { try await client.stop(first.id) }
        }
        await system.releaseReason()
        for _ in 0 ..< 200 {
            await Task.yield()
        }
        var tail = Updates(client)
        let current = await tail.until { _ in true }
        #expect(current?.phase == .idle)
        #expect(current?.recentEvents.contains { $0.kind == .failed(.timedOut) } == false)
        await client.shutdown()
    }

    @Test
    func `a newer start is never overwritten by the reason for the earlier failure`() async throws {
        let (first, _) = try Profiles.pair()
        let system = ParitySystem(records: [Profiles.record(first, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        await system.scriptDisconnectReason(.timedOut)
        await system.emit(first.id, .connecting)
        await system.emit(first.id, .disconnected)
        await system.emit(first.id, .connecting)
        await system.emit(first.id, .connected)
        let active = await updates.until { isActive($0, first) }
        #expect(active != nil)
        for _ in 0 ..< 200 {
            await Task.yield()
        }
        var tail = Updates(client)
        let current = await tail.until { _ in true }
        #expect(current.map { isActive($0, first) } == true)
        await client.shutdown()
    }
}

private extension EnablementAndFailureTests {
    @Test
    func `the category of a disconnect error carries no text and unknown errors are generic`() {
        let table: [(String, Int, TunnelError)] = [
            ("wgex.provider", 1, .secretsUnavailable), ("wgex.provider", 2, .invalidConfiguration(.invalidProfile)),
            ("wgex.provider", 3, .timedOut), ("wgex.provider", 4, .engine(code: 0)), ("wgex.provider", 5, .permissionDenied),
            ("wgex.provider", 6, .backendUnavailable), ("wgex.provider", 99, .backendUnavailable),
            ("NSCocoaErrorDomain", 1, .backendUnavailable),
        ]
        for (domain, code, expected) in table {
            #expect(DisconnectReason.category(domain: domain, code: code) == expected)
        }
    }
}

private func isFailed(_ status: TunnelStatus) -> Bool {
    if case .failed = status.phase { true } else { false }
}

/// The adapter says again that the manager is down; returns once the client has read that.
private func repeatIdle(_ manager: UUID, on system: ParitySystem, seenBy client: NEManagerClient) async {
    let before = await client.sequences[manager]
    await system.replay(manager, .disconnected)
    for _ in 0 ..< 10000 {
        if await client.sequences[manager] != before {
            return
        }
        await Task.yield()
    }
    Issue.record("the repeated status was never read")
}
