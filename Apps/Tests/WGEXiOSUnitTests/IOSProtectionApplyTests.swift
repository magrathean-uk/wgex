// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Testing
@testable import WGEX
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI

/// Protection saved while a tunnel runs is what the system will start next, whoever starts it (the kill switch must not
/// depend on the person tapping Restart now), and the page says so for exactly as long as the running session lacks it.
/// Every test runs the real composition over one fake system: the backend's client and every configuration write share it.
@MainActor @Suite(.serialized)
private struct IOSProtectionApplyTests {
    private struct Rig {
        let model: AppModel
        let system: FakeVPNSystem
        let keychain: FakeKeychain
        let root: URL
        let runner: Task<Void, Never>
        let home: UUID

        func finish() async {
            runner.cancel()
            await runner.value
            try? FileManager.default.removeItem(at: root)
        }
    }

    private func model(_ root: URL, _ system: FakeVPNSystem, _ keychain: FakeKeychain) -> AppModel {
        let client = NEManagerClient(system: system, platform: .iOS)
        return AppModel(composition: IOSAppComposition(
            container: root, keychain: keychain, backend: client, savedConfiguration: .over(client),
        ))
    }

    private func launch(_ root: URL, _ system: FakeVPNSystem, _ keychain: FakeKeychain) async throws -> (AppModel, Task<Void, Never>) {
        let model = model(root, system, keychain)
        let runner = Task { await model.run() }
        try await TunnelListSupport.until { !model.restorationPending }
        return (model, runner)
    }

    /// A launched app with one imported tunnel; `onDemand` gives it a rule, which arms the manager.
    private func rig(onDemand: Bool = false) async throws -> Rig {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-protection-\(UUID().uuidString)", isDirectory: true)
        let system = FakeVPNSystem(), keychain = FakeKeychain()
        let (model, runner) = try await launch(root, system, keychain)
        model.prepareFixture()
        await model.confirmImport()
        var profile = try #require(model.profiles.first)
        if onDemand {
            profile.onDemand = .wifiOnly(exceptSSIDs: [])
            try await model.store.save(profile)
            model.replaceProfile(profile)
            try await model.installProfile(profile)
            #expect(await model.followOnDemandRules(profile.id))
        }
        return Rig(model: model, system: system, keychain: keychain, root: root, runner: runner, home: profile.id)
    }

    private func connectFromApp(_ rig: Rig) async throws {
        await rig.model.setTunnel(rig.home, on: true)
        try await TunnelListSupport.until { AppModel.isActive(rig.model.status.phase) }
    }

    private func connectFromSettings(_ rig: Rig) async throws {
        await rig.system.startFromSettings(rig.home)
        try await TunnelListSupport.until { AppModel.isActive(rig.model.status.phase) }
    }

    private func armed(_ rig: Rig) -> ProtectionPolicy {
        IOSMigrationKillSwitch.armed(rig.model.profiles[0].protection)
    }

    private func forcesAllTraffic(_ configuration: ProtocolConfiguration?) -> Bool {
        configuration?.ios?.includeAllNetworks == true
    }

    // MARK: The kill switch reaches the system and the restarted session

    @Test
    func `a kill switch saved while an on-demand tunnel runs is in the saved configuration and the restarted session`() async throws {
        let rig = try await rig(onDemand: true)
        try await connectFromApp(rig)
        #expect(await rig.system.saved(rig.home)?.isOnDemandEnabled == true)
        #expect(await rig.model.saveProtection(armed(rig), for: rig.home))
        // The system holds it at once; the running session took the earlier configuration and the page says so.
        #expect(await forcesAllTraffic(rig.system.saved(rig.home)?.configuration))
        #expect(await !forcesAllTraffic(rig.system.session(rig.home)))
        #expect(rig.model.protectionRestartID == rig.home)
        await rig.model.restartTunnel(rig.home)
        try await TunnelListSupport.until { AppModel.isActive(rig.model.status.phase) }
        // Stopping and starting wrote nothing older back, and the new session started with the kill switch.
        let saved = try #require(await rig.system.saved(rig.home))
        #expect(forcesAllTraffic(saved.configuration) && saved.isOnDemandEnabled && saved.isEnabled)
        #expect(await forcesAllTraffic(rig.system.session(rig.home)))
        #expect(rig.model.protectionRestartID == nil)
        await rig.finish()
    }

    @Test
    func `a tunnel first started from Settings gets the kill switch through Restart now`() async throws {
        let rig = try await rig()
        #expect(await rig.system.saved(rig.home)?.isEnabled == false)
        try await connectFromSettings(rig)
        #expect(await rig.model.saveProtection(armed(rig), for: rig.home))
        #expect(rig.model.protectionRestartID == rig.home)
        await rig.model.restartTunnel(rig.home)
        try await TunnelListSupport.until { AppModel.isActive(rig.model.status.phase) }
        #expect(await forcesAllTraffic(rig.system.saved(rig.home)?.configuration))
        #expect(await forcesAllTraffic(rig.system.session(rig.home)))
        #expect(rig.model.protectionRestartID == nil)
        await rig.finish()
    }

    @Test
    func `the kill switch of a running tunnel is turned on by a restart, and the tunnel comes back up`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        #expect(await rig.model.armKillSwitch(armed(rig), for: rig.home))
        #expect(AppModel.isActive(rig.model.status.phase))
        #expect(await forcesAllTraffic(rig.system.session(rig.home)))
        #expect(!rig.model.killSwitchRestarting && rig.model.protectionRestartID == nil && rig.model.operationMessage == nil)
        await rig.finish()
    }

    @Test
    func `a restart whose start is refused ends the wait at once and says the tunnel is off`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        rig.model.applied.settleTimeout = .seconds(60)
        await rig.system.failStart(.backendUnavailable)
        let began = ContinuousClock.now
        #expect(await rig.model.armKillSwitch(armed(rig), for: rig.home))
        #expect(ContinuousClock.now - began < .seconds(10))
        #expect(rig.model.operationMessage == PlatformStrings.killSwitchTunnelOff)
        #expect(!rig.model.killSwitchRestarting)
        // The kill switch is saved for the next connection.
        #expect(await forcesAllTraffic(rig.system.saved(rig.home)?.configuration))
        try await TunnelListSupport.until { rig.model.status.phase == .idle }
        await rig.finish()
    }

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

    // MARK: One way to change protection

    @Test
    func `protection set on the shared value goes through the one save path and is written to the system`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        let model = rig.model
        model.protection = armed(rig)
        await model.savePreferences()
        #expect(await forcesAllTraffic(rig.system.saved(rig.home)?.configuration))
        #expect(model.protectionRestartID == rig.home)
        #expect(try await model.storedProfile(rig.home)?.protection.killSwitch == true)
        await rig.finish()
    }

    @Test
    func `a protection change the save refuses is shown undone`() async throws {
        let rig = try await rig()
        let model = rig.model
        var refused = try #require(model.profiles.first).protection
        refused.dnsPolicy = .split([])
        model.protection = refused
        await model.savePreferences()
        #expect(try model.protection == (#require(model.profiles.first).protection))
        #expect(try await model.storedProfile(rig.home)?.protection.dnsPolicy != .split([]))
        await rig.finish()
    }

    @Test
    func `a protection save that the install would refuse is refused while the tunnel runs, and nothing is written`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        let before = try #require(await rig.system.saved(rig.home))
        var invalid = try #require(rig.model.profiles.first).protection
        invalid.dnsPolicy = .split([])
        #expect(await !rig.model.saveProtection(invalid, for: rig.home))
        #expect(await rig.system.saved(rig.home) == before)
        #expect(try await rig.model.storedProfile(rig.home)?.protection.dnsPolicy != .split([]))
        #expect(rig.model.operationMessage == "Protection settings for “\(rig.model.profiles[0].name)” could not be saved.")
        #expect(rig.model.protectionRestartID == nil)
        await rig.finish()
    }

    @Test
    func `always-on lockdown arms the on-demand rule, from the editor and from the protection save`() async throws {
        let rig = try await rig()
        let model = rig.model
        let profile = try #require(model.profiles.first)
        await model.openEditor(profile)
        let editor = try #require(model.editor)
        var changed = try editor.validatedProfile()
        changed.protection.alwaysOnLockdown = true
        #expect(await model.commitEdit(changed, model: editor) == .saved)
        var saved = try #require(await rig.system.saved(rig.home))
        #expect(saved.isOnDemandEnabled && saved.isEnabled && !saved.configuration.onDemandRules.isEmpty)
        // Turned off again through the protection save: the rule is disarmed.
        var off = changed.protection
        off.alwaysOnLockdown = false
        #expect(await model.saveProtection(off, for: rig.home))
        saved = try #require(await rig.system.saved(rig.home))
        #expect(!saved.isOnDemandEnabled && saved.configuration.onDemandRules.isEmpty)
        await rig.finish()
    }

    // MARK: The system changes behind the app

    @Test
    func `a disconnect checks the saved configuration again and writes the profile's, without restarting`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        let model = rig.model
        model.profiles[0].protection.killSwitch = true
        await rig.model.setTunnel(rig.home, on: false)
        try await TunnelListSupport.eventually { await forcesAllTraffic(rig.system.saved(rig.home)?.configuration) }
        // The session ended: nothing waits for it.
        #expect(model.protectionRestartID == nil)
        await rig.finish()
    }
}
