// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Testing
@testable import WGEX
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI

/// What "pending" means, the mark around a protection write, and a stop that cannot read the settings. The rig and its
/// helpers are `IOSProtectionApplyTests`'.
internal extension IOSProtectionApplyTests {
    // MARK: Pending means the session started before the change

    @Test
    func `a change saved while the tunnel is still connecting stays pending until that session ends`() async throws {
        let rig = try await rig()
        await rig.system.holdConnecting(true)
        await rig.model.setTunnel(rig.home, on: true)
        try await TunnelListSupport.until { rig.model.isTunnelOn(rig.home) }
        #expect(await rig.model.saveProtection(armed(rig), for: rig.home))
        #expect(rig.model.protectionRestartID == rig.home)
        // The tunnel connects later than the change was written: the connection still began before it.
        await rig.system.setConnectedDate(Date().addingTimeInterval(60), for: rig.home)
        await rig.system.finishConnecting(rig.home)
        try await TunnelListSupport.until { AppModel.isActive(rig.model.status.phase) }
        try await Task.sleep(for: .milliseconds(100))
        #expect(rig.model.protectionRestartID == rig.home)
        #expect(await !forcesAllTraffic(rig.system.session(rig.home)))
        await rig.model.setTunnel(rig.home, on: false)
        try await TunnelListSupport.until { rig.model.applied.pending.isEmpty }
        #expect(rig.model.protectionRestartID == nil)
        await rig.finish()
    }

    @Test
    func `the pending mark is stored with the change and survives a relaunch while the tunnel runs`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        #expect(await rig.model.saveProtection(armed(rig), for: rig.home))
        // On disk already: nothing else has saved the preferences since.
        let file = rig.root.appendingPathComponent("ios-shell.json")
        let stored = try JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: file))
        #expect(stored.protectionPending == [rig.home])
        rig.runner.cancel()
        let (second, runner) = try await launch(rig.root, rig.system, rig.keychain)
        try await TunnelListSupport.until { second.protectionRestartID == rig.home }
        runner.cancel()
        await runner.value
        await rig.finish()
    }

    @Test
    func `a mark kept from an earlier launch ends when the system says the tunnel is idle`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        #expect(await rig.model.saveProtection(armed(rig), for: rig.home))
        rig.runner.cancel()
        // The tunnel went down while the app was away.
        await rig.system.stopFromSettings(rig.home)
        let (second, runner) = try await launch(rig.root, rig.system, rig.keychain)
        try await TunnelListSupport.until { second.applied.pending.isEmpty }
        let file = rig.root.appendingPathComponent("ios-shell.json")
        #expect(try JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: file)).protectionPending == nil)
        runner.cancel()
        await runner.value
        await rig.finish()
    }

    @Test
    func `a configuration that differs from its profile is written again without restarting anything`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        let model = rig.model
        model.profiles[0].protection.killSwitch = true
        await model.reconcileInstalledConfigurations()
        #expect(await forcesAllTraffic(rig.system.saved(rig.home)?.configuration))
        #expect(await !forcesAllTraffic(rig.system.session(rig.home)))
        #expect(model.protectionRestartID == rig.home)
        // The mark is on disk in the same step.
        let file = rig.root.appendingPathComponent("ios-shell.json")
        #expect(try JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: file)).protectionPending == [rig.home])
        await rig.finish()
    }

    @Test
    func `a kill switch saved in the editor while the system has the tunnel connecting is pending for that session`() async throws {
        let rig = try await rig()
        await rig.system.holdConnecting(true)
        await rig.model.setTunnel(rig.home, on: true)
        try await TunnelListSupport.until { rig.model.isTunnelOn(rig.home) }
        let model = rig.model
        await model.openEditor(model.profiles[0])
        let editor = try #require(model.editor)
        var changed = try editor.validatedProfile()
        changed.protection.killSwitch = true
        #expect(await model.commitEdit(changed, model: editor) == .saved)
        #expect(await forcesAllTraffic(rig.system.saved(rig.home)?.configuration))
        #expect(await !forcesAllTraffic(rig.system.session(rig.home)))
        // The page says "after the tunnel restarts" for the running session, which began before the write.
        #expect(model.protectionRestartID == rig.home)
        await rig.finish()
    }

    @Test
    func `turning lockdown off never re-arms on-demand for a tunnel that was disconnected`() async throws {
        let rig = try await rig(onDemand: true)
        let model = rig.model
        var policy = try #require(model.profiles.first).protection
        policy.alwaysOnLockdown = true
        #expect(await model.saveProtection(policy, for: rig.home))
        #expect(await rig.system.saved(rig.home)?.isOnDemandEnabled == true)
        try await connectFromApp(rig)
        await model.setTunnel(rig.home, on: false)
        try await TunnelListSupport.until { model.status.phase == .idle }
        #expect(await rig.system.saved(rig.home)?.isOnDemandEnabled == false)
        policy.alwaysOnLockdown = false
        #expect(await model.saveProtection(policy, for: rig.home))
        // The tunnel keeps its own Wi-Fi rule but the person turned it off: it stays off.
        #expect(await rig.system.saved(rig.home)?.isOnDemandEnabled == false)
        await rig.finish()
    }

    // MARK: The mark is written first and ends with its session

    @Test
    func `the pending mark is on disk before the system is written, and a failed write takes it back`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        let file = rig.root.appendingPathComponent("ios-shell.json")
        let write = rig.model.applied.access.write
        rig.model.applied.access.write = { _ in throw TunnelError.backendUnavailable }
        #expect(await !rig.model.saveProtection(armed(rig), for: rig.home))
        #expect(rig.model.protectionRestartID == nil)
        #expect(try JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: file)).protectionPending == nil)
        let seen = Seen()
        rig.model.applied.access.write = { profile in
            await seen.note(try? JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: file)).protectionPending)
            return try await write(profile)
        }
        #expect(await rig.model.saveProtection(armed(rig), for: rig.home))
        #expect(await seen.marks == [rig.home])
        #expect(rig.model.protectionRestartID == rig.home)
        await rig.finish()
    }

    @Test
    func `a mark follows the provider's session start: a reassert and a relaunch keep it, a new session ends it, silence keeps it`(
    ) async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        #expect(await rig.model.saveProtection(armed(rig), for: rig.home))
        let file = rig.root.appendingPathComponent("ios-shell.json")
        #expect(try JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: file)).protectionSessions?
            .map(\.profileID) == [rig.home])
        // The same session reported again, and a reassert that gives the connection a new connected date (the provider's start
        // does not change): the mark stays, because only the provider's start tells the session.
        rig.model.receive(rig.model.status)
        await rig.system.setConnectedDate(Date().addingTimeInterval(30), for: rig.home)
        rig.model.receive(rig.model.status)
        try await Task.sleep(for: .milliseconds(150))
        #expect(rig.model.protectionRestartID == rig.home)
        // No answer from the provider keeps the mark.
        await rig.system.silenceProvider(true)
        rig.model.receive(rig.model.status)
        try await Task.sleep(for: .milliseconds(150))
        #expect(rig.model.protectionRestartID == rig.home)
        await rig.system.silenceProvider(false)
        // A relaunch with the same session keeps the mark: the start was stored with it.
        rig.runner.cancel()
        let (second, runner) = try await launch(rig.root, rig.system, rig.keychain)
        try await TunnelListSupport.until { second.protectionRestartID == rig.home }
        // The system restarted the tunnel while the app was away or the status was not seen (no idle): a new session read the
        // change, and the mark ends.
        await rig.system.startNewSession(rig.home, at: Date().addingTimeInterval(120))
        second.receive(second.status)
        try await TunnelListSupport.until { second.applied.pending.isEmpty }
        #expect(try JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: file)).protectionPending == nil)
        runner.cancel()
        await runner.value
        await rig.finish()
    }

    @Test
    func `an idle that follows no other state ends a mark only when the system says the tunnel is idle`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        // A second app instance whose first status is a replayed idle, with the mark kept from before.
        let fresh = model(rig.root, rig.system, rig.keychain)
        fresh.applied.pending = [rig.home]
        fresh.receive(.idle)
        try await Task.sleep(for: .milliseconds(150))
        #expect(fresh.applied.pending == [rig.home], "The system still has the tunnel connected")
        await rig.system.stopFromSettings(rig.home)
        fresh.receive(.idle)
        try await TunnelListSupport.until { fresh.applied.pending.isEmpty }
        await rig.finish()
    }

    @Test
    func `a restart that ends with the tunnel off stops the wait at once`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        rig.model.applied.settleTimeout = .seconds(60)
        await rig.system.holdConnecting(true)
        let began = ContinuousClock.now
        let arming = Task { await rig.model.armKillSwitch(armed(rig), for: rig.home) }
        try await TunnelListSupport
            .until { rig.model.status.phase.isPreparing && rig.model.killSwitchRestartingID == rig.home && !rig.model.isBusy }
        // The connection ends without a reason after the wait has seen it prepare.
        try await Task.sleep(for: .milliseconds(300))
        await rig.system.stopFromSettings(rig.home)
        #expect(await arming.value)
        #expect(ContinuousClock.now - began < .seconds(10))
        #expect(rig.model.operationMessage == PlatformStrings.killSwitchTunnelOff)
        await rig.finish()
    }

    // MARK: Stop when the settings cannot be read

    @Test
    func `a disconnect while the settings cannot be read stops the tunnel and says on-demand may bring it back`() async throws {
        let rig = try await rig(onDemand: true)
        try await connectFromApp(rig)
        await rig.system.failLoads(true)
        await rig.model.setTunnel(rig.home, on: false)
        try await TunnelListSupport.until { rig.model.status.phase == .idle }
        #expect(
            rig.model.operationMessage == IOSEditFeedback.mayComeBack(rig.model.profileName(rig.home)),
            "\(rig.model.operationMessage ?? "nil")",
        )
        await rig.finish()
    }
}

private actor Seen {
    private(set) var marks: [UUID]?

    func note(_ value: [UUID]?) {
        marks = value
    }
}

private extension TunnelPhase {
    var isPreparing: Bool {
        if case .preparing = self { true } else { false }
    }
}
