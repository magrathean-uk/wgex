// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Testing
@testable import WGEX
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI

/// Records what the pause asks of the notification centre.
private actor NoticeRecorder: SignInPauseNotifying {
    let allowed: Bool
    private(set) var asked = 0
    private(set) var scheduled: [Date] = []
    private(set) var cancelled = 0

    init(allowed: Bool = true) { self.allowed = allowed }

    func askPermissionOnce() { asked += 1 }
    func schedule(endingAt date: Date, now _: Date) { if allowed { scheduled.append(date) } }
    func cancel() { cancelled += 1; scheduled = [] }
}

/// A manual clock for the window.
private final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var date = Date(timeIntervalSince1970: 1_800_000_000)
    var now: Date { lock.withLock { date } }
    func advance(_ seconds: TimeInterval) { lock.withLock { date = date.addingTimeInterval(seconds) } }
}

/// Pause for Sign-In over the real composition and one fake system: every configuration write goes through the backend's
/// client, so these tests see what a start by anyone would read, and what the running session took.
@MainActor @Suite(.serialized)
private struct IOSSignInPauseTests {
    private struct Rig {
        let model: AppModel
        let system: FakeVPNSystem
        let keychain: FakeKeychain
        let notices: NoticeRecorder
        let clock: Clock
        let root: URL
        let runner: Task<Void, Never>
        let home: UUID
        var file: URL { root.appendingPathComponent("ios-shell.json") }

        @MainActor func stored() throws -> ShellPreferences {
            try JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: file))
        }

        func finish() async {
            runner.cancel()
            await runner.value
            try? FileManager.default.removeItem(at: root)
        }
    }

    private func launch(
        _ root: URL, _ system: FakeVPNSystem, _ keychain: FakeKeychain, _ clock: Clock, _ notices: NoticeRecorder,
    ) async throws -> (AppModel, Task<Void, Never>) {
        let client = NEManagerClient(system: system, platform: .iOS)
        let model = AppModel(composition: IOSAppComposition(
            container: root, keychain: keychain, backend: client, savedConfiguration: .over(client),
        ))
        model.applied.signInNow = { clock.now }
        model.applied.signInPoll = .milliseconds(10)
        model.applied.pauseNotices = notices
        let runner = Task { await model.run() }
        try await TunnelListSupport.until { !model.restorationPending }
        return (model, runner)
    }

    /// One tunnel with the kill switch saved on, connected from the app.
    private func rig(notices: NoticeRecorder = NoticeRecorder(), onDemand: Bool = false, lockdown: Bool = false) async throws -> Rig {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-pause-\(UUID().uuidString)", isDirectory: true)
        let system = FakeVPNSystem(), keychain = FakeKeychain(), clock = Clock()
        let (model, runner) = try await launch(root, system, keychain, clock, notices)
        model.prepareFixture()
        await model.confirmImport()
        var profile = try #require(model.profiles.first)
        let home = profile.id
        if onDemand {
            profile.onDemand = .wifiOnly(exceptSSIDs: [])
            try await model.store.save(profile)
            model.replaceProfile(profile)
            try await model.installProfile(profile)
            #expect(await model.followOnDemandRules(home))
        }
        var policy = IOSMigrationKillSwitch.armed(model.protection)
        policy.alwaysOnLockdown = lockdown
        #expect(await model.saveProtection(policy, for: home))
        await model.setTunnel(home, on: true)
        try await TunnelListSupport.until { AppModel.isActive(model.status.phase) }
        return Rig(model: model, system: system, keychain: keychain, notices: notices, clock: clock, root: root, runner: runner, home: home)
    }

    private func forcesAll(_ configuration: ProtocolConfiguration?) -> Bool {
        configuration?.ios?.includeAllNetworks == true
    }

    private func settled(_ model: AppModel) async throws {
        try await TunnelListSupport.until { AppModel.isActive(model.status.phase) && !model.isBusy }
    }

    private func savedKillSwitch(_ rig: Rig) async throws -> Bool {
        try #require(await rig.model.storedProfile(rig.home)).protection.killSwitch
    }

    @Test
    func `a pause writes the configuration without the kill switch and restarts the tunnel, leaving the saved setting alone`() async throws {
        let rig = try await rig()
        let model = rig.model
        await model.startSignInPause(rig.home)
        try await settled(model)
        #expect(model.signInPause?.profileID == rig.home)
        #expect(await !forcesAll(rig.system.saved(rig.home)?.configuration), "A start by anyone now reads the window's configuration")
        #expect(await !forcesAll(rig.system.session(rig.home)), "The restarted session runs without the kill switch")
        #expect(try await savedKillSwitch(rig) && model.profiles[0].protection.killSwitch, "The saved setting never changes")
        // The new session took everything written: nothing waits, in memory or on disk, and the window is on disk.
        #expect(model.protectionRestartID == nil)
        let stored = try rig.stored()
        #expect(stored.signInPause == model.signInPause && stored.protectionPending == nil)
        // The question was asked once, before the window, and the end is scheduled for the window's end.
        #expect(await rig.notices.asked == 1)
        #expect(await rig.notices.scheduled == [model.signInPause?.endsAt])
        // Nothing rewrites the configuration while the window is open, and a second window is not offered.
        await model.reconcileInstalledConfigurations()
        await model.startSignInPause(rig.home)
        #expect(await !forcesAll(rig.system.saved(rig.home)?.configuration))
        await rig.finish()
    }

    @Test
    func `ending early writes the saved setting back, restarts the tunnel with the kill switch and removes the notice`() async throws {
        let rig = try await rig()
        let model = rig.model
        await model.startSignInPause(rig.home)
        try await settled(model)
        await model.endSignInPause()
        try await settled(model)
        #expect(model.signInPause == nil)
        #expect(await forcesAll(rig.system.saved(rig.home)?.configuration))
        #expect(await forcesAll(rig.system.session(rig.home)))
        #expect(try await savedKillSwitch(rig))
        #expect(model.protectionRestartID == nil, "The restart took the saved setting: nothing is pending")
        let stored = try rig.stored()
        #expect(stored.signInPause == nil && stored.protectionPending == nil)
        #expect(await rig.notices.scheduled.isEmpty)
        #expect(await rig.notices.cancelled == 1)
        await rig.finish()
    }

    @Test
    func `the window ends by itself after two minutes`() async throws {
        let rig = try await rig()
        let model = rig.model
        await model.startSignInPause(rig.home)
        try await settled(model)
        rig.clock.advance(IOSSignInPause.length - 1)
        try await Task.sleep(for: .milliseconds(60))
        #expect(model.signInPause != nil, "One second early the window is still open")
        rig.clock.advance(1)
        try await TunnelListSupport.until { model.signInPause == nil }
        try await settled(model)
        #expect(await forcesAll(rig.system.session(rig.home)))
        #expect(model.protectionRestartID == nil)
        await rig.finish()
    }

    @Test
    func `a relaunch during the window goes on with it and still shows the saved setting`() async throws {
        let rig = try await rig()
        await rig.model.startSignInPause(rig.home)
        try await settled(rig.model)
        let end = try #require(rig.model.signInPause).endsAt
        rig.runner.cancel()
        let (second, runner) = try await launch(rig.root, rig.system, rig.keychain, rig.clock, rig.notices)
        #expect(second.signInPause?.endsAt == end)
        #expect(await !forcesAll(rig.system.saved(rig.home)?.configuration), "The window's configuration is left as it is")
        #expect(second.protectionRestartID == nil)
        #expect(try await second.storedProfile(rig.home)?.protection.killSwitch == true)
        runner.cancel()
        await runner.value
        await rig.finish()
    }

    @Test
    func `a relaunch after the window ended restores the saved setting at once and keeps the pending mark true until the restart`(
    ) async throws {
        let rig = try await rig()
        await rig.model.startSignInPause(rig.home)
        try await settled(rig.model)
        rig.runner.cancel()
        // The two minutes pass while the app is not running; the tunnel keeps running on the paused configuration.
        rig.clock.advance(IOSSignInPause.length + 30)
        // The launch is read without the status loop, so the moment before the first report can be looked at.
        let client = NEManagerClient(system: rig.system, platform: .iOS)
        let second = AppModel(composition: IOSAppComposition(
            container: rig.root, keychain: rig.keychain, backend: client, savedConfiguration: .over(client),
        ))
        let clock = rig.clock
        second.applied.signInNow = { clock.now }
        second.applied.pauseNotices = rig.notices
        await second.loadStoredState()
        #expect(second.signInPause == nil)
        #expect(await forcesAll(rig.system.saved(rig.home)?.configuration), "The saved setting is written back at launch")
        #expect(await !forcesAll(rig.system.session(rig.home)), "The running session has not taken it")
        #expect(try rig.stored().protectionPending == [rig.home], "The mark says so, on disk, until the tunnel restarts")
        #expect(await rig.notices.cancelled >= 1, "A notice that was delivered while the app was away is removed")
        // The first report that shows the tunnel up restarts it, and the mark ends.
        var report = NEManagerClient.status(.connected)
        report.activeProfileID = rig.home
        second.receive(report)
        try await TunnelListSupport.eventually { await forcesAll(rig.system.session(rig.home)) }
        try await TunnelListSupport.until { second.applied.pending.isEmpty && !second.isBusy }
        #expect(try rig.stored().protectionPending == nil)
        await rig.finish()
    }

    @Test
    func `turning the tunnel off in the app ends the window and puts the saved setting back`() async throws {
        let rig = try await rig()
        let model = rig.model
        await model.startSignInPause(rig.home)
        try await settled(model)
        await model.setTunnel(rig.home, on: false)
        try await TunnelListSupport.until { model.signInPause == nil }
        #expect(await forcesAll(rig.system.saved(rig.home)?.configuration))
        try await TunnelListSupport.until { model.applied.pending.isEmpty }
        await rig.finish()
    }

    @Test
    func `a protection change saved during the window keeps the configuration paused and is in force when the window ends`() async throws {
        let rig = try await rig()
        let model = rig.model
        await model.startSignInPause(rig.home)
        try await settled(model)
        var changed = try #require(await model.storedProfile(rig.home)).protection
        changed.dnsPolicy = .systemDefault
        #expect(await model.saveProtection(changed, for: rig.home))
        #expect(await !forcesAll(rig.system.saved(rig.home)?.configuration), "The one writer does not undo the pause")
        #expect(try await model.storedProfile(rig.home)?.protection.dnsPolicy == .systemDefault)
        await model.endSignInPause()
        try await settled(model)
        #expect(await forcesAll(rig.system.saved(rig.home)?.configuration))
        #expect(await forcesAll(rig.system.session(rig.home)))
        await rig.finish()
    }

    @Test
    func `a refusal of notifications changes nothing else about the pause`() async throws {
        let rig = try await rig(notices: NoticeRecorder(allowed: false))
        await rig.model.startSignInPause(rig.home)
        try await settled(rig.model)
        #expect(rig.model.signInPause != nil)
        #expect(await !forcesAll(rig.system.session(rig.home)))
        #expect(await rig.notices.asked == 1)
        #expect(await rig.notices.scheduled.isEmpty)
        await rig.finish()
    }

    @Test
    func `a pause that cannot be written changes nothing and says so`() async throws {
        let rig = try await rig()
        let model = rig.model
        let access = model.applied.access
        model.applied.access = SavedConfigurationAccess(
            tunnels: access.tunnels, write: { _ in throw TunnelError.backendUnavailable },
            connectedDate: access.connectedDate, hasSystem: access.hasSystem, install: access.install, stop: access.stop,
        )
        await model.startSignInPause(rig.home)
        #expect(model.signInPause == nil && model.operationMessage == PlatformStrings.signInPauseFailed)
        #expect(await forcesAll(rig.system.saved(rig.home)?.configuration))
        let stored = try rig.stored()
        #expect(stored.signInPause == nil && stored.protectionPending == nil)
        await rig.finish()
    }

    // MARK: Always-on lockdown, on-demand, and what the system says

    @Test
    func `a tunnel with always-on lockdown is never paused`() async throws {
        let rig = try await rig(lockdown: true)
        let model = rig.model
        await model.startSignInPause(rig.home)
        #expect(model.signInPause == nil && model.operationMessage == PlatformStrings.signInPauseLockdown)
        #expect(await forcesAll(rig.system.saved(rig.home)?.configuration) && forcesAll(rig.system.session(rig.home)))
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
        second.applied.signInPause = try #require(rig.model.signInPause)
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
