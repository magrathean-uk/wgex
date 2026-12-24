// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Testing
@testable import WGEX
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI

/// The pause's guards: lockdown, on-demand, and what the system says. The rig is `IOSSignInPauseTests`'.
internal extension IOSSignInPauseTests {
    // MARK: Always-on lockdown, on-demand, and what the system says

    @Test
    func `a tunnel with always-on lockdown is never paused`() async throws {
        let rig = try await rig(lockdown: true)
        let model = rig.model
        await model.startSignInPause(rig.home)
        #expect(model.signInPause == nil && model.operationMessage == PlatformStrings.signInPauseLockdown)
        #expect(await forcesAll(rig.system.saved(rig.home)?.configuration))
        #expect(await forcesAll(rig.system.session(rig.home)))
        #expect(try rig.stored().signInPause == nil)
        await rig.finish()
    }

    @Test
    func `turning lockdown on while a pause is open ends the pause first`() async throws {
        let rig = try await rig()
        let model = rig.model
        await model.startSignInPause(rig.home)
        try await settled(model)
        var policy = try #require(await model.storedProfile(rig.home)).protection
        policy.alwaysOnLockdown = true
        #expect(await model.saveProtection(policy, for: rig.home))
        #expect(model.signInPause == nil)
        let saved = try #require(await rig.system.saved(rig.home))
        #expect(forcesAll(saved.configuration), "The saved lockdown is what the configuration holds, not a paused copy")
        #expect(!saved.configuration.onDemandRules.isEmpty && saved.isOnDemandEnabled, "Lockdown's connect rule is armed")
        await rig.finish()
    }

    @Test
    func `turning lockdown on in the editor while a pause is open ends the pause first`() async throws {
        let rig = try await rig()
        let model = rig.model
        await model.startSignInPause(rig.home)
        try await settled(model)
        await model.openEditor(model.profiles[0])
        let editor = try #require(model.editor)
        var changed = try editor.validatedProfile()
        changed.protection.alwaysOnLockdown = true
        #expect(await model.commitEdit(changed, model: editor) == .saved)
        #expect(model.signInPause == nil)
        #expect(try rig.stored().signInPause == nil)
        let saved = try #require(await rig.system.saved(rig.home))
        #expect(forcesAll(saved.configuration), "The saved lockdown is what the configuration holds, not a paused copy")
        #expect(!saved.configuration.onDemandRules.isEmpty && saved.isOnDemandEnabled, "Lockdown's connect rule is armed")
        await rig.finish()
    }

    @Test
    func `a pause that ends with the tunnel idle arms on-demand again from the saved rules and starts nothing`() async throws {
        let rig = try await rig(onDemand: true)
        let model = rig.model
        await model.startSignInPause(rig.home)
        try await settled(model)
        // The pause's restart took on-demand down and the phone then lost the tunnel (a restart, a failed reconnect).
        await rig.system.changeBehind(rig.home) { $0.isOnDemandEnabled = false }
        await rig.system.stopFromSettings(rig.home)
        try await TunnelListSupport.until { model.status.phase == .idle }
        rig.clock.advance(IOSSignInPause.length + 1)
        try await TunnelListSupport.until { model.signInPause == nil && !model.isBusy }
        #expect(await rig.system.saved(rig.home)?.isOnDemandEnabled == true, "The saved rules bring the tunnel back")
        #expect(await forcesAll(rig.system.saved(rig.home)?.configuration))
        #expect(await rig.system.session(rig.home) == nil, "The end starts nothing")
        await rig.finish()
    }

    @Test
    func `a pause the person ends by turning the tunnel off in the app arms nothing`() async throws {
        let rig = try await rig(onDemand: true)
        let model = rig.model
        await model.startSignInPause(rig.home)
        try await settled(model)
        await model.setTunnel(rig.home, on: false)
        try await TunnelListSupport.until { model.signInPause == nil && !model.isBusy }
        #expect(await rig.system.saved(rig.home)?.isOnDemandEnabled == false, "Off in WGEX stays off")
        await rig.finish()
    }

    @Test
    func `a pause is never started on a tunnel the system finds idle, at the start or at the end`() async throws {
        let rig = try await rig()
        let model = rig.model
        // The tunnel went idle between the confirmation and the write: nothing is paused, and nothing is started.
        let write = model.applied.access.write
        let system = rig.system, home = rig.home
        model.applied.access.write = { profile in
            await system.stopFromSettings(home)
            return try await write(profile)
        }
        await model.startSignInPause(rig.home)
        #expect(model.signInPause == nil && model.operationMessage == PlatformStrings.signInPauseFailed)
        #expect(await forcesAll(rig.system.saved(rig.home)?.configuration))
        #expect(await rig.system.session(rig.home) == nil)
        #expect(try rig.stored().signInPause == nil && model.applied.pending.isEmpty)
        model.applied.access.write = write
        // At the end: the person turned the tunnel off in Settings while WGEX was away; the app's status is not updated yet.
        await model.setTunnel(rig.home, on: true)
        try await settled(model)
        await model.startSignInPause(rig.home)
        try await settled(model)
        await rig.system.stopFromSettings(rig.home)
        rig.clock.advance(IOSSignInPause.length + 10)
        await model.endSignInPause(restart: true)
        try await Task.sleep(for: .milliseconds(100))
        #expect(model.signInPause == nil)
        #expect(await rig.system.session(rig.home) == nil, "WGEX does not turn on a tunnel the person turned off")
        #expect(model.applied.pending.isEmpty)
        await rig.finish()
    }

    @Test
    func `switching to another tunnel ends the pause on the first one and restarts nothing`() async throws {
        let rig = try await rig()
        let model = rig.model
        model.prepareFixture()
        await model.confirmImport()
        let other = try #require(model.profiles.first { $0.id != rig.home }).id
        await model.startSignInPause(rig.home)
        try await settled(model)
        await model.setTunnel(other, on: true)
        try await TunnelListSupport.until { model.signInPause == nil && !model.isBusy }
        #expect(await forcesAll(rig.system.saved(rig.home)?.configuration), "A later start of the first tunnel reads the kill switch")
        #expect(await rig.system.session(rig.home) == nil)
        #expect(try rig.stored().signInPause == nil)
        await rig.finish()
    }

    @Test
    func `an end that fails is tried again until it works, and one whose VPN configuration is gone drops the window`() async throws {
        let rig = try await rig()
        let model = rig.model
        model.applied.signInRetryFirst = .milliseconds(20)
        model.applied.signInRetryEvery = .milliseconds(20)
        await model.startSignInPause(rig.home)
        try await settled(model)
        let write = model.applied.access.write
        model.applied.access.write = { _ in throw TunnelError.backendUnavailable }
        rig.clock.advance(IOSSignInPause.length + 1)
        try await TunnelListSupport.until { model.operationMessage == PlatformStrings.signInPauseNotRestored }
        try await Task.sleep(for: .milliseconds(100))
        #expect(model.signInPause != nil, "Still recorded, and still being tried")
        model.applied.access.write = write
        try await TunnelListSupport.until { model.signInPause == nil }
        #expect(try await TunnelListSupport.eventually { await forcesAll(rig.system.saved(rig.home)?.configuration) } == ())
        #expect(try rig.stored().signInPause == nil)
        await rig.finish()
    }

    @Test
    func `a window whose VPN configuration no longer exists is dropped and never applies to a later install`() async throws {
        let rig = try await rig()
        let model = rig.model
        await model.startSignInPause(rig.home)
        try await settled(model)
        await rig.system.remove(rig.home)
        await model.endSignInPause()
        #expect(model.signInPause == nil)
        #expect(try rig.stored().signInPause == nil)
        let profile = try #require(model.profiles.first)
        #expect(model.effectiveConfigurationProfile(profile) == profile, "A later install is written as saved, not paused")
        await rig.finish()
    }

    @Test
    func `a relaunch that finds the tunnel idle sets no restart for later, and the launch's own read is never cut short`() async throws {
        let rig = try await rig()
        await rig.model.startSignInPause(rig.home)
        try await settled(rig.model)
        rig.runner.cancel()
        await rig.system.stopFromSettings(rig.home)
        rig.clock.advance(IOSSignInPause.length + 30)
        let client = NEManagerClient(system: rig.system, platform: .iOS)
        let second = AppModel(composition: IOSAppComposition(
            container: rig.root, keychain: rig.keychain, backend: client, savedConfiguration: .over(client),
        ))
        let clock = rig.clock
        second.applied.signInNow = { clock.now }
        second.applied.pauseNotices = rig.notices
        // Back in the foreground while the launch is still reading: the check leaves the window to the launch.
        let open = try #require(rig.model.signInPause)
        second.applied.signInPause = open
        #expect(second.restorationPending)
        await second.checkSignInPause()
        #expect(second.signInPause != nil)
        second.applied.signInPause = nil
        await second.loadStoredState()
        #expect(second.signInPause == nil && second.applied.restartForEndedPause == nil, "The write found the tunnel idle")
        #expect(second.applied.pending.isEmpty)
        await rig.finish()
    }
}
