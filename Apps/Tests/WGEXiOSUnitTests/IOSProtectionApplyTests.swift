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
            #expect(await model.followOnDemandRules(profile.id) == .followed)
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
        #expect(rig.model.killSwitchRestartingID == nil && rig.model.protectionRestartID == nil && rig.model.operationMessage == nil)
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
        #expect(rig.model.killSwitchRestartingID == nil)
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

// MARK: What the page says of a session, and what a save or a stop leaves behind

private extension IOSProtectionApplyTests {
    private func page(_ rig: Rig, exclusions: [String] = []) throws -> IOSTunnelPagePresentation {
        var profile = try #require(rig.model.profiles.first { $0.id == rig.home })
        profile.exclusions = try TunnelExclusions(entries: exclusions)
        return IOSTunnelPagePresentation(
            profile: profile, status: rig.model.status, activeProfileID: rig.model.activeProfileID, userInitiated: true,
            statistics: nil, protection: profile.protection, device: .iPhone, report: rig.model.reportState,
        )
    }

    /// A second tunnel beside `home`, with its own on-demand options.
    private func addOffice(_ rig: Rig, onDemand: OnDemandPolicy = .off) async throws -> TunnelProfile {
        try rig.model.importFile(Data(TunnelListSupport.configuration().utf8), name: "Office", isArchive: false)
        await rig.model.confirmImport()
        var office = try #require(rig.model.profiles.first { $0.name == "Office" })
        office.onDemand = onDemand
        return office
    }

    @Test
    func `a kill switch saved in the editor while the tunnel is connecting waits for a restart and is not shown as on`() async throws {
        let rig = try await rig()
        await rig.system.holdConnecting(true)
        await rig.model.setTunnel(rig.home, on: true)
        try await TunnelListSupport.until { rig.model.isTunnelOn(rig.home) }
        try await rig.model.openEditor(#require(rig.model.profiles.first))
        let editor = try #require(rig.model.editor)
        var changed = try editor.validatedProfile()
        changed.protection = armed(rig)
        #expect(await rig.model.commitEdit(changed, model: editor) == .saved)
        #expect(rig.model.protectionRestartID == rig.home)
        await rig.system.finishConnecting(rig.home)
        try await TunnelListSupport.until { AppModel.isActive(rig.model.status.phase) }
        #expect(await forcesAllTraffic(rig.system.saved(rig.home)?.configuration))
        #expect(await !forcesAllTraffic(rig.system.session(rig.home)))
        #expect(rig.model.protectionRestartID == rig.home)
        // The mark is on disk, so a relaunch still offers the restart.
        let file = rig.root.appendingPathComponent("ios-shell.json")
        #expect(try JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: file)).protectionPending == [rig.home])
        await rig.finish()
    }

    @Test
    func `a tunnel the system reports connected reads Active with its live rows, and one on its way up says so`() async throws {
        let rig = try await rig()
        await rig.system.holdConnecting(true)
        await rig.model.setTunnel(rig.home, on: true)
        try await TunnelListSupport.until { rig.model.isTunnelOn(rig.home) }
        #expect(try page(rig).status.word == MacStrings.menuActivating)
        await rig.system.finishConnecting(rig.home)
        try await TunnelListSupport.until { AppModel.isActive(rig.model.status.phase) }
        let active = try page(rig)
        #expect(active.status.state == .active && active.status.word == MacStrings.active)
        #expect(active.status.detail == MacStrings.connected)
        #expect(active.groups.map(\.id).contains("traffic"))
        await rig.model.setTunnel(rig.home, on: false)
        try await TunnelListSupport.until { rig.model.status.phase == .idle }
        #expect(try page(rig).status.word == MacStrings.inactive)
        await rig.finish()
    }

    @Test
    func `exclusions are not known until the tunnel has answered, and then say what it does not apply`() async throws {
        let rig = try await rig()
        let entries = ["192.0.2.0/24", "gone.example.com"]
        try await connectFromApp(rig)
        #expect(try page(rig, exclusions: entries).exclusionLines.map(\.state) == [.notKnown, .notKnown])
        var answer = TunnelStatus.idle
        answer.unresolvedExclusions = ["gone.example.com"]
        await rig.system.answer(providerStatus: answer)
        await (rig.model.backend as? NEManagerClient)?.refreshProviderReport()
        try await TunnelListSupport.until { rig.model.status.measuredAt != nil }
        let shown = try page(rig, exclusions: entries)
        #expect(shown.exclusionLines.map(\.state) == [.applied, .notApplied(.notResolved)])
        #expect(shown.groups.first { $0.id == "protection" }?.note == UserStrings.exclusionUnresolved(["gone.example.com"]))
        await rig.finish()
    }

    /// The live sample of a tunnel whose server has just answered; ends with the returned task.
    private func watchHandshake(_ rig: Rig) async throws -> Task<Void, Never> {
        rig.model.readStatistics = {
            try TunnelStatistics(
                generation: 1, sampledAt: .now, interfaceName: "utun1", listenPort: nil,
                peers: [PeerStatistics(
                    publicKey: PrivateKey.generate().publicKey(), endpoint: nil, lastHandshake: .now,
                    rxBytes: 1, txBytes: 1, persistentKeepalive: nil,
                )],
            )
        }
        let watcher = Task { await rig.model.watchStatistics() }
        try await TunnelListSupport.until { rig.model.statistics != nil }
        return watcher
    }

    /// What the app does with the answer to the first tunnel's question, without the views that ask it and time it.
    @Test(arguments: [true, false])
    func `the answer to the kill switch offer is what the system holds after the first connection`(on: Bool) async throws {
        let rig = try await rig()
        let model = rig.model
        await model.answerFirstTunnelOffer(killSwitch: on, for: [rig.home])
        // On disk at once, so the answer is kept when the app ends before the tunnel first connects.
        let file = rig.root.appendingPathComponent("ios-shell.json")
        let stored = try JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: file))
        #expect(stored.firstTunnelOffer == IOSFirstTunnelOffer(killSwitch: on, tunnel: rig.home))
        // Nothing is blocked before the tunnel has proved itself.
        #expect(model.killSwitchDue(connectionStart: .now - 60, attempted: []) == nil)
        try await connectFromApp(rig)
        #expect(await !forcesAllTraffic(rig.system.session(rig.home)))
        let watcher = try await watchHandshake(rig)
        let due = model.killSwitchDue(connectionStart: .now - 60, attempted: [])
        #expect(due == (on ? rig.home : nil))
        if let due { await model.applyPendingKillSwitch(to: due) }
        watcher.cancel()
        await watcher.value
        #expect(await forcesAllTraffic(rig.system.saved(rig.home)?.configuration) == on)
        #expect(await forcesAllTraffic(rig.system.session(rig.home)) == on)
        #expect(model.profiles.first?.protection.killSwitch == on)
        #expect(model.firstTunnelOffer?.killSwitchChosen == on && model.firstTunnelOffer?.pending.isEmpty == true)
        await rig.finish()
    }

    @Test
    func `a chosen kill switch that cannot be saved stays waiting and is marked`() async throws {
        let rig = try await rig()
        await rig.model.answerFirstTunnelOffer(killSwitch: true, for: [rig.home])
        try await connectFromApp(rig)
        await rig.system.failSave(.permissionDenied)
        await rig.model.applyPendingKillSwitch(to: rig.home)
        #expect(rig.model.firstTunnelOffer?.pending == [rig.home] && rig.model.firstTunnelOffer?.failed == [rig.home])
        #expect(rig.model.profiles.first?.protection.killSwitch == false)
        #expect(await !forcesAllTraffic(rig.system.saved(rig.home)?.configuration))
        await rig.system.failSave(nil)
        await rig.finish()
    }

    @Test
    func `a failed kill switch save is tried once per launch, whichever screen asks`() async throws {
        let rig = try await rig()
        let model = rig.model
        await model.answerFirstTunnelOffer(killSwitch: true, for: [rig.home])
        try await connectFromApp(rig)
        let watcher = try await watchHandshake(rig)
        #expect(model.killSwitchAwaitsSample)
        #expect(model.claimKillSwitchDue(connectionStart: .now - 60) == rig.home)
        await rig.system.failSave(.permissionDenied)
        await model.applyPendingKillSwitch(to: rig.home)
        #expect(model.firstTunnelOffer?.failed == [rig.home])
        // The second screen finds the claim: no second try, and no more reads for it.
        #expect(model.claimKillSwitchDue(connectionStart: .now - 60) == nil)
        #expect(!model.killSwitchAwaitsSample)
        watcher.cancel()
        await watcher.value
        await rig.system.failSave(nil)
        await rig.finish()
    }

    @Test
    func `an editor left open keeps the kill switch from being applied, and its save cannot turn it off`() async throws {
        let rig = try await rig()
        let model = rig.model
        await model.answerFirstTunnelOffer(killSwitch: true, for: [rig.home])
        try await connectFromApp(rig)
        let watcher = try await watchHandshake(rig)
        let opened = model.profiles[0]
        await model.openEditor(opened)
        #expect(model.claimKillSwitchDue(connectionStart: .now - 60) == nil)
        // A save that was already on its way when the editor opened still lands.
        await model.applyPendingKillSwitch(to: rig.home)
        #expect(model.profiles.first?.protection.killSwitch == true)
        let editor = try #require(model.editor)
        #expect(await model.commitEdit(opened, model: editor) == .saved)
        #expect(model.profiles.first?.protection.killSwitch == true)
        #expect(await forcesAllTraffic(rig.system.saved(rig.home)?.configuration))
        watcher.cancel()
        await watcher.value
        await rig.finish()
    }

    @Test
    func `the open Log asks the tunnel for its handshakes and lists them with what the app saw`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        #expect(rig.model.status.recentEvents.map(\.kind) == [.phaseChanged, .protectionChanged(.protected)])
        var answer = TunnelStatus.idle
        answer.record(TunnelEvent(date: Date(), kind: .handshakeCompleted, generation: nil))
        await rig.system.answer(providerStatus: answer)
        let watcher = Task { await rig.model.watchLog() }
        try await TunnelListSupport.until { rig.model.status.recentEvents.contains { $0.kind == .handshakeCompleted } }
        watcher.cancel()
        await watcher.value
        await rig.finish()
    }

    @Test
    func `on-demand saved for another tunnel leaves the running one alone and says when it starts to work`() async throws {
        let rig = try await rig()
        try await connectFromApp(rig)
        let office = try await addOffice(rig, onDemand: .wifiOnly(exceptSSIDs: []))
        await rig.model.openEditor(office)
        let editor = try #require(rig.model.editor)
        #expect(await rig.model.commitEdit(office, model: editor) == .saved)
        #expect(rig.model.operationMessage == IOSEditFeedback.onDemandWaits("Office"))
        #expect(await rig.system.saved(office.id)?.isEnabled == false)
        #expect(await rig.system.saved(rig.home)?.isEnabled == true)
        #expect(rig.model.isTunnelOn(rig.home))
        // Nothing is left to retry: starting the tunnel arms it.
        #expect(rig.model.pendingOnDemandActivation.isEmpty)
        await rig.finish()
    }

    @Test
    func `a restart whose stop is not confirmed arms connect on demand again`() async throws {
        let rig = try await rig(onDemand: true)
        try await connectFromApp(rig)
        await rig.system.failStop(.timedOut)
        await rig.model.restartTunnel(rig.home)
        #expect(await rig.system.saved(rig.home)?.isOnDemandEnabled == true)
        #expect(rig.model.operationMessage == IOSEditFeedback.restartFailed(rig.model.profileName(rig.home)))
        await rig.system.failStop(nil)
        await rig.finish()
    }

    @Test
    func `turning always-on lockdown off does not arm a tunnel the person switched off`() async throws {
        let rig = try await rig(onDemand: true)
        var policy = rig.model.profiles[0].protection
        policy.alwaysOnLockdown = true
        #expect(await rig.model.saveProtection(policy, for: rig.home))
        await rig.model.setTunnel(rig.home, on: false)
        #expect(await rig.system.saved(rig.home)?.isOnDemandEnabled == false)
        policy.alwaysOnLockdown = false
        // The check that follows a disconnect may still be running.
        try await TunnelListSupport.until { !rig.model.isBusy }
        #expect(await rig.model.saveProtection(policy, for: rig.home))
        let saved = try #require(await rig.system.saved(rig.home))
        #expect(!saved.isOnDemandEnabled && !saved.configuration.onDemandRules.isEmpty)
        await rig.finish()
    }

    @Test
    func `a stop that could not turn connect on demand off says that the tunnel may come back`() async throws {
        let rig = try await rig(onDemand: true)
        try await connectFromApp(rig)
        await rig.system.failLoads(1)
        await rig.model.setTunnel(rig.home, on: false)
        #expect(rig.model.operationMessage == IOSEditFeedback.mayComeBack(rig.model.profileName(rig.home)))
        #expect(await rig.system.session(rig.home) == nil)
        await rig.finish()
    }

    @Test
    func `the check of the saved configurations reads the system once, however many tunnels are saved`() async throws {
        let rig = try await rig()
        _ = try await addOffice(rig)
        let before = await rig.system.loads
        await rig.model.reconcileInstalledConfigurations()
        #expect(await rig.system.loads == before + 1)
        await rig.finish()
    }

    @Test
    func `a tunnel whose VPN configuration was removed in Settings is set up again and started from its switch`() async throws {
        let rig = try await rig()
        await rig.system.removeBehind(rig.home)
        try await connectFromApp(rig)
        #expect(rig.model.operationMessage == nil)
        #expect(await rig.system.saved(rig.home)?.isEnabled == true)
        await rig.finish()
    }

    @Test
    func `a refused permission when starting is named with its remedy`() async throws {
        let rig = try await rig()
        await rig.system.removeBehind(rig.home)
        await rig.system.failSave(.permissionDenied)
        await rig.model.setTunnel(rig.home, on: true)
        #expect(rig.model.operationMessage == IOSFailureCopy.permissionNeeded)
        #expect(await rig.system.session(rig.home) == nil)
        await rig.finish()
    }
}
