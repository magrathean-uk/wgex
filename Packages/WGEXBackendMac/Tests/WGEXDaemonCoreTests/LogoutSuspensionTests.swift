// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// A tunnel stopped by a logout stays down until its owner starts it, whatever the daemon does meanwhile.
@Suite(.timeLimit(.minutes(1)))
private struct LogoutSuspensionTests {
    private func turnLockdownOn(_ harness: ControllerHarness) async throws {
        var settings = MacGlobalSettings.defaults
        settings.lockdown = true
        try await harness.controller.setGlobalSettings(settings)
    }

    private func engines(_ harness: ControllerHarness) -> Int {
        harness.trace.calls.filter { $0 == "engine.create" }.count
    }

    /// The runtime loads the blocking policy, which rewrites the journalled policy and token, before it reconciles.
    @Test(arguments: [false, true])
    func `a reboot after a logout keeps the tunnel down until its owner starts it`(lockdown: Bool) async throws {
        let harness = try ControllerHarness(); try await harness.install()
        if lockdown {
            try await turnLockdownOn(harness)
        }
        _ = try await harness.start()
        try await harness.controller.consoleUserChanged(nil)
        #expect(engines(harness) == 1)
        try await harness.ports.apply(.disconnected) // A reboot leaves an empty packet filter.

        let offset = harness.trace.calls.count
        let replacement = try harness.replacementController()
        try await replacement.prepareStartupBlocking()
        #expect(harness.trace.calls.dropFirst(offset).contains("pf.error"))
        try await replacement.reconcileAtStartup()
        #expect(engines(harness) == 1)
        #expect(await replacement.status.phase == .idle)
        #expect(await replacement.status.protection == (lockdown ? .blocked : .unprotected))
        #expect(await harness.ports.policy == (lockdown ? .lockdown : .disconnected))
        let kept = try DaemonJournal(directory: harness.directory).snapshot()
        #expect(kept.loginSuspended == true)
        #expect(kept.intent?.profileID == harness.profile.id)

        let generation = try await replacement.start(
            profileID: harness.profile.id, connectionUID: ControllerHarness.uid, secrets: ControllerHarness.bundle(),
        )
        #expect(await replacement.status.phase == .active(generation))
        let resumed = try DaemonJournal(directory: harness.directory).snapshot()
        #expect(resumed.loginSuspended == false)
        #expect(resumed.generation == generation)
        #expect(resumed.intent?.profileID == harness.profile.id)
        await replacement.cancelBackgroundWork()
    }

    @Test
    func `a daemon that dies during the logout stop finishes it and does not reconnect`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        _ = try await harness.start()
        await harness.controller.cancelBackgroundWork()
        try harness.journal.mutate(generation: nil) { $0.loginSuspended = true }
        #expect(!harness.journal.snapshot().resources.isEmpty)

        let replacement = try harness.replacementController()
        try await replacement.prepareStartupBlocking()
        try await replacement.reconcileAtStartup()
        #expect(engines(harness) == 1)
        #expect(await replacement.status.phase == .idle)
        #expect(await harness.ports.ownedRoutes().isEmpty)
        #expect(await harness.ports.dnsItems.isEmpty)
        #expect(try DaemonJournal(directory: harness.directory).snapshot().resources.isEmpty)
    }

    /// The journal keeps the intent across a logout, so it must not stand in for the intended tunnel.
    @Test
    func `a logout under Lockdown gives none of the tunnel's exclusions to the packet filter`() async throws {
        let harness = try ControllerHarness()
        var profile = harness.profile
        profile.exclusions = try TunnelExclusions(entries: ["198.51.100.0/24", "1911"])
        try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        try await turnLockdownOn(harness)
        _ = try await harness.start()
        let connected = try #require(await harness.ports.modifiers.last)
        #expect(!connected.exclusions.isEmpty && !connected.exclusionPorts.isEmpty)

        let offset = await harness.ports.modifiers.count
        try await harness.controller.consoleUserChanged(nil)
        #expect(harness.journal.snapshot().intent?.profileID == profile.id)
        let later = await harness.ports.modifiers.dropFirst(offset)
        #expect(!later.isEmpty)
        #expect(later.allSatisfy { $0.lockdown && $0.exclusions.isEmpty && $0.exclusionPorts.isEmpty })
        #expect(await harness.ports.policy == .lockdown)
        #expect(await harness.controller.status.protection == .blocked)
    }
}
