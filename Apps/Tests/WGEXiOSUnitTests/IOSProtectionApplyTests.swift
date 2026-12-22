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
internal struct IOSProtectionApplyTests {
    internal struct Rig {
        internal let model: AppModel
        internal let system: FakeVPNSystem
        internal let keychain: FakeKeychain
        internal let root: URL
        internal let runner: Task<Void, Never>
        internal let home: UUID

        internal func finish() async {
            runner.cancel()
            await runner.value
            try? FileManager.default.removeItem(at: root)
        }
    }

    internal func model(_ root: URL, _ system: FakeVPNSystem, _ keychain: FakeKeychain) -> AppModel {
        let client = NEManagerClient(system: system, platform: .iOS)
        return AppModel(composition: IOSAppComposition(
            container: root, keychain: keychain, backend: client, savedConfiguration: .over(client),
        ))
    }

    internal func launch(_ root: URL, _ system: FakeVPNSystem, _ keychain: FakeKeychain) async throws -> (AppModel, Task<Void, Never>) {
        let model = model(root, system, keychain)
        let runner = Task { await model.run() }
        try await TunnelListSupport.until { !model.restorationPending }
        return (model, runner)
    }

    /// A launched app with one imported tunnel; `onDemand` gives it a rule, which arms the manager.
    internal func rig(onDemand: Bool = false) async throws -> Rig {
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

    internal func connectFromApp(_ rig: Rig) async throws {
        await rig.model.setTunnel(rig.home, on: true)
        try await TunnelListSupport.until { AppModel.isActive(rig.model.status.phase) }
    }

    internal func connectFromSettings(_ rig: Rig) async throws {
        await rig.system.startFromSettings(rig.home)
        try await TunnelListSupport.until { AppModel.isActive(rig.model.status.phase) }
    }

    internal func armed(_ rig: Rig) -> ProtectionPolicy {
        IOSMigrationKillSwitch.armed(rig.model.profiles[0].protection)
    }

    internal func forcesAllTraffic(_ configuration: ProtocolConfiguration?) -> Bool {
        configuration?.ios?.includeAllNetworks == true
    }

    // MARK: The kill switch reaches the system and the restarted session

    @Test
    internal func `a kill switch saved while an on-demand tunnel runs reaches the saved setting and the new session`() async throws {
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
    internal func `a tunnel first started from Settings gets the kill switch through Restart now`() async throws {
        let rig = try await rig()
        #expect(await rig.system.saved(rig.home)?.isEnabled == false)
        try await connectFromSettings(rig)
        #expect(await rig.model.saveProtection(armed(rig), for: rig.home))
        #expect(rig.model.protectionRestartID == rig.home)
        // Saving the protection did not deselect the running tunnel: that would end it.
        #expect(await rig.system.saved(rig.home)?.isEnabled == true)
        await rig.model.restartTunnel(rig.home)
        try await TunnelListSupport.until { AppModel.isActive(rig.model.status.phase) }
        #expect(await forcesAllTraffic(rig.system.saved(rig.home)?.configuration))
        #expect(await forcesAllTraffic(rig.system.session(rig.home)))
        #expect(rig.model.protectionRestartID == nil)
        await rig.finish()
    }

    @Test
    internal func `the kill switch of a running tunnel is turned on by a restart, and the tunnel comes back up`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        #expect(await rig.model.armKillSwitch(armed(rig), for: rig.home))
        #expect(AppModel.isActive(rig.model.status.phase))
        #expect(await forcesAllTraffic(rig.system.session(rig.home)))
        #expect(!rig.model.killSwitchRestarting && rig.model.protectionRestartID == nil && rig.model.operationMessage == nil)
        await rig.finish()
    }

    @Test
    internal func `a restart whose start is refused ends the wait at once and says the tunnel is off`() async throws {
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

    // MARK: One way to change protection

    @Test
    internal func `protection set on the shared value goes through the one save path and is written to the system`() async throws {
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
    internal func `a protection change the save refuses is shown undone`() async throws {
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
    internal func `a protection save that the install would refuse is refused while the tunnel runs, and nothing is written`() async throws {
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
    internal func `always-on lockdown arms the on-demand rule, from the editor and from the protection save`() async throws {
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
    internal func `a disconnect checks the saved configuration again and writes the profile's, without restarting`() async throws {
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
