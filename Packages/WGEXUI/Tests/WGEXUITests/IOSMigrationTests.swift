// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXUI

private func < (lhs: Int?, rhs: Int?) -> Bool {
    guard let lhs, let rhs else { return false }
    return lhs < rhs
}

private struct IOSMigrationTests {
    private let old = UUID(), first = UUID(), second = UUID()

    // MARK: The step

    @Test func `Bringing tunnels comes after the explanation and before turning the other VPN off`() {
        let order = IOSOnboardingStep.allCases
        #expect(IOSOnboardingStep.explainsBeforeInstall)
        #expect(order.firstIndex(of: .explainVPN) < order.firstIndex(of: .bringTunnels))
        #expect(order.firstIndex(of: .bringTunnels) < order.firstIndex(of: .turnOffWireGuard))
        #expect(order.firstIndex(of: .turnOffWireGuard) < order.firstIndex(of: .killSwitch))
    }

    @Test func `Skipping the import skips the steps that need a tunnel`() {
        #expect(IOSOnboardingStep.sequence(imported: false, fromWireGuard: true) == [.welcome, .explainVPN, .bringTunnels])
        #expect(IOSOnboardingStep.bringTunnels.following(imported: false, fromWireGuard: true) == nil, "Skip ends the setup")
        #expect(IOSOnboardingStep.bringTunnels.following(imported: true, fromWireGuard: true) == .turnOffWireGuard)
        #expect(IOSOnboardingStep.connect.preceding(imported: true, fromWireGuard: true) == .killSwitch)
        #expect(IOSOnboardingStep.connect.following(imported: true, fromWireGuard: true) == nil)
        #expect(IOSOnboardingStep.connect.position(imported: true, fromWireGuard: true) == 6)
    }

    @Test func `Tunnels from elsewhere never bring up the WireGuard app`() {
        let steps = IOSOnboardingStep.sequence(imported: true, fromWireGuard: false)
        #expect(steps == [.welcome, .explainVPN, .bringTunnels, .killSwitch, .connect])
        #expect(IOSOnboardingStep.killSwitch.preceding(imported: true, fromWireGuard: false) == .bringTunnels)
        #expect(IOSOnboardingStep.connect.position(imported: true, fromWireGuard: false) == 5)
    }

    @Test func `A run saved on a closing step of an earlier version comes back on the one that replaced it`() {
        #expect(IOSOnboardingStep(name: "onDemand") == .connect && IOSOnboardingStep(name: "forceAllTraffic") == .connect)
        #expect(IOSOnboardingStep(name: "gone") == nil)
    }

    @Test func `The answer about the WireGuard app is asked once and kept, and an older run counts as a move from it`() throws {
        var progress = IOSMigrationProgress(existing: [])
        #expect(progress.origin == .unanswered && !progress.isFromWireGuard)
        let open = try JSONDecoder().decode(IOSMigrationProgress.self, from: JSONEncoder().encode(progress))
        #expect(open.origin == .unanswered)
        progress.answer(.elsewhere)
        #expect(try JSONDecoder().decode(IOSMigrationProgress.self, from: JSONEncoder().encode(progress)).origin == .elsewhere)
        let older = #"{"phase":"completed","stepName":"forceAllTraffic","baseline":[]}"#
        let decoded = try JSONDecoder().decode(IOSMigrationProgress.self, from: Data(older.utf8))
        #expect(decoded.isFromWireGuard && decoded.leftOut.isEmpty)
    }

    @Test func `The import step explains the export and names every source`() {
        let body = PlatformStrings.migrationBringBody
        #expect(body.contains("Export Tunnels to Zip") && body.contains("Files") && body.contains(".conf"))
        #expect(body.contains("QR") && body.contains("paste") && body.contains("Nothing connects yet"))
        #expect(PlatformStrings.migrationSkip == "Skip")
    }

    // MARK: Progress and resume

    @Test func `Progress survives a relaunch and resumes at its step`() throws {
        var progress = IOSMigrationProgress(existing: [old])
        progress.moved(to: .turnOffWireGuard)
        let decoded = try JSONDecoder().decode(IOSMigrationProgress.self, from: JSONEncoder().encode(progress))
        #expect(decoded == progress && decoded.step == .turnOffWireGuard && decoded.resumesOnLaunch)
    }

    @Test func `Finish Later resumes, Stop Migration and a finished run do not`() {
        var later = IOSMigrationProgress(existing: [])
        later.moved(to: .killSwitch); later.finishLater()
        #expect(later.phase == .paused && later.resumesOnLaunch && later.step == .killSwitch)
        later.resume()
        #expect(later.phase == .running)
        var stopped = later; stopped.stop()
        #expect(!stopped.resumesOnLaunch)
        stopped.moved(to: .bringTunnels)
        #expect(stopped.phase == .stopped)
        var done = later; done.complete()
        #expect(!done.resumesOnLaunch)
        done.finishLater()
        #expect(done.phase == .completed)
    }

    @Test func `An unknown saved step resumes at the import step`() throws {
        let json = #"{"phase":"running","stepName":"gone","baseline":[],"killSwitchApplied":[],"suggestionShown":false}"#
        let progress = try JSONDecoder().decode(IOSMigrationProgress.self, from: Data(json.utf8))
        #expect(progress.step == .bringTunnels)
    }

    @Test func `The tunnels a run brought in are the ones that were not there before`() {
        let progress = IOSMigrationProgress(existing: [old])
        #expect(progress.imported(in: [old, first, second]) == [first, second])
        #expect(progress.imported(in: [old]).isEmpty)
    }

    // MARK: Turn off WireGuard

    @Test func `Continue needs both confirmations and the hint never decides`() {
        var confirmation = IOSTurnOffConfirmation()
        #expect(!confirmation.canContinue)
        confirmation.tunnelOff = true
        #expect(!confirmation.canContinue && !IOSVPNHint.canContinue(confirmation, hint: false))
        confirmation.onDemandOff = true
        #expect(IOSVPNHint.canContinue(confirmation, hint: true) && IOSVPNHint.canContinue(confirmation, hint: false))
    }

    @Test func `The hint reads VPN-like interfaces and is only a hint`() {
        #expect(IOSVPNHint.seemsActive(interfaceNames: ["en0", "utun4"], usesOtherInterface: false))
        #expect(IOSVPNHint.seemsActive(interfaceNames: ["ipsec0"], usesOtherInterface: false))
        #expect(IOSVPNHint.seemsActive(interfaceNames: ["en0"], usesOtherInterface: true))
        #expect(!IOSVPNHint.seemsActive(interfaceNames: ["en0", "pdp_ip0"], usesOtherInterface: false))
        #expect(PlatformStrings.migrationVPNHint.contains("only a hint"))
    }

    @Test func `The copy says what WGEX cannot see and what to turn off`() {
        let body = PlatformStrings.migrationTurnOffBody
        #expect(body.contains("one VPN") && body.contains("can't see or control") && body.contains("switches the other VPN off"))
        #expect(body.contains("On-Demand") && body.contains("take over again"))
    }

    // MARK: Kill switch

    @Test func `The kill switch is offered off and warns about the local network`() {
        #expect(!ProtectionPolicy(ipv6Policy: .tunnel).killSwitch)
        #expect(PlatformStrings.migrationKillSwitchWarning.contains("local network"))
    }

    @Test func `Turning it on arms only the kill switch and blocks the local network`() {
        let policy = IOSMigrationKillSwitch.armed(ProtectionPolicy(ipv6Policy: .blockOutside))
        #expect(policy.killSwitch && !policy.alwaysOnLockdown && policy.ipv6Policy == .blockOutside)
        #expect(policy.effectiveIOS.includeAllNetworks && !policy.effectiveIOS.excludeLocalNetworks)
    }

    @Test func `Choosing the kill switch saves nothing, it only queues the imported tunnels`() {
        var progress = IOSMigrationProgress(existing: [old])
        progress.chooseKillSwitch(false, imported: [first, second])
        #expect(!progress.killSwitchChosen && progress.killSwitchPending.isEmpty)
        progress.chooseKillSwitch(true, imported: [first, second])
        #expect(progress.killSwitchChosen && progress.killSwitchPending == [first, second] && progress.killSwitchApplied.isEmpty)
        progress.appliedKillSwitch(to: first); progress.appliedKillSwitch(to: first)
        #expect(progress.killSwitchApplied == [first] && progress.killSwitchPending == [second])
        progress.chooseKillSwitch(true, imported: [first, second])
        #expect(progress.killSwitchPending == [second])
        progress.chooseKillSwitch(false, imported: [first, second])
        #expect(progress.killSwitchPending.isEmpty)
    }

    @Test func `A failed save stays pending and visible until it is applied`() {
        var progress = IOSMigrationProgress(existing: [])
        progress.chooseKillSwitch(true, imported: [first, second])
        progress.failedKillSwitch(for: first); progress.failedKillSwitch(for: first)
        progress.failedKillSwitch(for: old)
        #expect(progress.killSwitchFailed == [first] && progress.killSwitchPending == [first, second])
        #expect(progress.failedKillSwitchCount(knownIDs: [first, second]) == 1)
        #expect(progress.failedKillSwitchCount(knownIDs: [second]) == 0)
        #expect(IOSMigrationHome.failedKillSwitchCount(progress, knownIDs: [first]) == 1)
        #expect(IOSMigrationHome.failedKillSwitchCount(nil, knownIDs: [first]) == 0)
        progress.appliedKillSwitch(to: first)
        #expect(progress.killSwitchFailed.isEmpty && progress.killSwitchPending == [second])
    }

    @Test func `The choice, the pending saves and the failures survive a relaunch`() throws {
        var progress = IOSMigrationProgress(existing: [old])
        progress.chooseKillSwitch(true, imported: [first, second])
        progress.failedKillSwitch(for: second); progress.appliedKillSwitch(to: first)
        let decoded = try JSONDecoder().decode(IOSMigrationProgress.self, from: JSONEncoder().encode(progress))
        #expect(decoded == progress && decoded.killSwitchChosen && decoded.killSwitchPending == [second])
        #expect(decoded.killSwitchFailed == [second] && decoded.killSwitchApplied == [first])
    }

    @Test func `Progress saved before the kill switch was deferred still decodes`() throws {
        let json = #"{"phase":"paused","stepName":"killSwitch","baseline":[]}"#
        let progress = try JSONDecoder().decode(IOSMigrationProgress.self, from: Data(json.utf8))
        #expect(progress.phase == .paused && !progress.killSwitchChosen && progress.killSwitchPending.isEmpty)
        #expect(progress.killSwitchFailed.isEmpty && progress.killSwitchApplied.isEmpty && !progress.suggestionShown)
    }

    @Test func `Stop Migration drops the saves that were waiting`() {
        var progress = IOSMigrationProgress(existing: [])
        progress.chooseKillSwitch(true, imported: [first])
        progress.failedKillSwitch(for: first)
        progress.stop()
        #expect(progress.killSwitchPending.isEmpty && progress.killSwitchFailed.isEmpty)
    }

    // MARK: Applying after the first connection

    private let t0 = Date(timeIntervalSince1970: 1000)

    private func pendingProgress() -> IOSMigrationProgress {
        var progress = IOSMigrationProgress(existing: [old])
        progress.chooseKillSwitch(true, imported: [first, second])
        return progress
    }

    private func due(
        _ observation: IOSMigrationKillSwitch.Observation, start: Date? = nil, attempted: Set<UUID> = [],
        known: [UUID]? = nil, progress: IOSMigrationProgress? = nil, untested: Set<UUID> = [],
    ) -> UUID? {
        IOSMigrationKillSwitch.due(
            pending: (progress ?? pendingProgress()).killSwitchPending, untested: untested,
            observation: observation, connectionStart: start ?? t0,
            attempted: attempted, knownIDs: known ?? [old, first, second],
        )
    }

    private func seen(_ id: UUID?, active: Bool = true, current: Bool = true, handshake: Date?) -> IOSMigrationKillSwitch.Observation {
        .init(profileID: id, isActive: active, reportIsCurrent: current, handshake: handshake)
    }

    @Test func `A connected tunnel with a handshake after the connection began is due`() {
        #expect(due(seen(first, handshake: t0 + 1)) == first)
    }

    @Test func `A handshake from before or at the connection start is not proof`() {
        #expect(due(seen(first, handshake: t0)) == nil)
        #expect(due(seen(first, handshake: t0 - 60)) == nil)
        #expect(due(seen(first, handshake: nil)) == nil)
    }

    @Test func `Nothing is due while connecting, on a stale report, or without a start`() {
        #expect(due(seen(first, active: false, handshake: t0 + 1)) == nil)
        #expect(due(seen(first, current: false, handshake: t0 + 1)) == nil)
        #expect(due(seen(nil, handshake: t0 + 1)) == nil)
        #expect(IOSMigrationKillSwitch.due(
            pending: pendingProgress().killSwitchPending, observation: seen(first, handshake: t0 + 1), connectionStart: nil,
            attempted: [], knownIDs: [first],
        ) == nil)
    }

    @Test func `Only pending tunnels that still exist are due, and only once per launch`() {
        #expect(due(seen(old, handshake: t0 + 1)) == nil)
        #expect(due(seen(first, handshake: t0 + 1), known: [old, second]) == nil)
        #expect(due(seen(first, handshake: t0 + 1), attempted: [first]) == nil)
        #expect(due(seen(second, handshake: t0 + 1), attempted: [first]) == second)
        var progress = pendingProgress()
        progress.appliedKillSwitch(to: first)
        #expect(due(seen(first, handshake: t0 + 1), progress: progress) == nil)
        #expect(due(seen(first, handshake: t0 + 1), progress: IOSMigrationProgress(existing: [])) == nil)
    }

    @Test func `A failed tunnel is due again in a later launch, which starts with nothing attempted`() {
        var progress = pendingProgress()
        progress.failedKillSwitch(for: first)
        #expect(due(seen(first, handshake: t0 + 1), attempted: [first], progress: progress) == nil)
        #expect(due(seen(first, handshake: t0 + 1), attempted: [], progress: progress) == first)
    }

    @Test func `The connection start follows the tunnel that is on and waits for the system's answer`() {
        var watch = IOSMigrationConnectionStart()
        #expect(watch.start(for: first) == nil)
        let window = IOSMigrationConnectionStart.unknownStartWindow, slack = IOSMigrationConnectionStart.connectedDateSlack
        // No start is published while the connected-date lookup has not answered: the self-test must not begin on a guess.
        watch.observe(on: first)
        #expect(watch.start(for: first) == nil)
        // An answer of nothing is the only case that uses the three-minute fallback.
        watch.resolve(on: first, now: t0, connectedAt: nil)
        #expect(watch.start(for: first) == t0 - window && watch.start(for: second) == nil && watch.start(for: nil) == nil)
        // The same tunnel seen again keeps its start; a date that answers later replaces it.
        watch.observe(on: first)
        #expect(watch.start(for: first) == t0 - window)
        watch.resolve(on: first, now: t0 + 60, connectedAt: t0 - 40)
        #expect(watch.start(for: first) == t0 - 40 - slack)
        watch.observe(on: second)
        #expect(watch.start(for: second) == nil && watch.start(for: first) == nil)
        // An answer for a tunnel that is no longer the one observed is dropped.
        watch.resolve(on: first, now: t0 + 61, connectedAt: t0)
        #expect(watch.start(for: first) == nil && watch.start(for: second) == nil)
        watch.resolve(on: second, now: t0 + 60, connectedAt: t0 + 55)
        #expect(watch.start(for: second) == t0 + 55 - slack)
        watch.observe(on: nil)
        #expect(watch.start(for: second) == nil)
    }

    @Test func `A tunnel already up when the app opens is judged by its own connect time`() {
        // Started from Settings while WGEX was away: its handshake came before the app first saw it.
        var watch = IOSMigrationConnectionStart()
        let connected = t0 - 30, handshake = t0 - 28
        watch.observe(on: first)
        watch.resolve(on: first, now: t0, connectedAt: connected)
        #expect(handshake > (watch.start(for: first) ?? .distantFuture))
        // A handshake of an earlier connection of the same tunnel does not count.
        #expect(!(t0 - 200 > (watch.start(for: first) ?? .distantFuture)))
    }

    @Test func `The kill switch step says it is saved after the first connection`() {
        let body = PlatformStrings.migrationKillSwitchBody
        #expect(body.contains("only after that tunnel has connected once") && body.contains("reconnects that tunnel once"))
        #expect(PlatformStrings.firstTunnelKillSwitchBody.contains("reconnects once"))
        #expect(PlatformStrings.migrationKillSwitchNotSaved.contains("tries again"))
    }

    // MARK: Finish setting up

    @Test func `A run left for later is offered again and reopens at its step`() {
        #expect(!IOSMigrationHome.offersFinish(nil))
        var progress = IOSMigrationProgress(existing: [])
        #expect(progress.entryStep == .bringTunnels)
        progress.moved(to: .killSwitch)
        #expect(!IOSMigrationHome.offersFinish(progress))
        progress.chooseKillSwitch(true, imported: [first])
        progress.finishLater()
        #expect(IOSMigrationHome.offersFinish(progress) && progress.entryStep == .killSwitch && progress.killSwitchChosen)
        progress.resume()
        #expect(!IOSMigrationHome.offersFinish(progress) && progress.phase == .running && progress.step == .killSwitch)
    }

    @Test func `A stopped or finished run is not offered again and opens at the start`() {
        var stopped = IOSMigrationProgress(existing: [])
        stopped.moved(to: .turnOffWireGuard); stopped.stop()
        var done = IOSMigrationProgress(existing: [])
        done.complete()
        for progress in [stopped, done] {
            #expect(!IOSMigrationHome.offersFinish(progress) && progress.entryStep == .welcome)
        }
        #expect(PlatformStrings.migrationFinishSettingUp == "Finish setting up")
        #expect(PlatformStrings.migrationUnfinishedDetail.contains("later"))
    }

    // MARK: Return guide

    @Test func `The clean-up alert carries a three step guide back to WireGuard`() {
        #expect(PlatformStrings.migrationReturnSteps.count == 3)
        let message = PlatformStrings.migrationCleanupMessage(tested: ["Home"], leftOut: [])
        #expect(message.contains(PlatformStrings.migrationCleanupBody) && message.contains("VPN in the iOS Settings app"))
        for (index, step) in PlatformStrings.migrationReturnSteps.enumerated() {
            #expect(message.contains("\(index + 1). \(step)"))
        }
        #expect(PlatformStrings.migrationReturnSteps[1].contains("WireGuard") && PlatformStrings.migrationReturnSteps[0].contains("WGEX"))
        #expect(PlatformStrings.migrationCatalogue.contains(PlatformStrings.migrationReturnSteps[2]))
    }

    // MARK: After the first connection
}

private extension IOSMigrationTests {
    @Test func `The suggestion is due once, after a finished run's first connection passed its test`() {
        var progress = IOSMigrationProgress(existing: [old])
        progress.answer(.wireGuardApp)
        let ids = [old, first]
        #expect(!progress.suggestsCleanup(connectedID: first, knownIDs: ids))
        progress.complete()
        #expect(!progress.suggestsCleanup(connectedID: nil, knownIDs: ids))
        #expect(!progress.suggestsCleanup(connectedID: first, knownIDs: [old]))
        #expect(!progress.suggestsCleanup(connectedID: old, knownIDs: ids))
        // A tunnel that has not passed the self-test, or failed it, is never followed by the clean-up advice.
        #expect(!progress.suggestsCleanup(connectedID: first, knownIDs: ids))
        progress.passedSelfTest(first)
        #expect(progress.suggestsCleanup(connectedID: first, knownIDs: ids))
        progress.shownSuggestion()
        #expect(!progress.suggestsCleanup(connectedID: first, knownIDs: ids))
        var stopped = IOSMigrationProgress(existing: [old])
        stopped.answer(.wireGuardApp); stopped.passedSelfTest(first); stopped.stop()
        #expect(!stopped.suggestsCleanup(connectedID: first, knownIDs: ids))
        var elsewhere = IOSMigrationProgress(existing: [old])
        elsewhere.answer(.elsewhere); elsewhere.passedSelfTest(first); elsewhere.complete()
        #expect(!elsewhere.suggestsCleanup(connectedID: first, knownIDs: ids), "there is nothing in WireGuard to clean up")
    }

    @Test func `With two imported tunnels the suggestion waits for the second one's test`() {
        var progress = IOSMigrationProgress(existing: [old])
        progress.answer(.wireGuardApp); progress.complete()
        progress.passedSelfTest(first)
        #expect(!progress.suggestsCleanup(connectedID: first, knownIDs: [old, first, second]))
        progress.passedSelfTest(second)
        #expect(progress.suggestsCleanup(connectedID: second, knownIDs: [old, first, second]))
    }

    @Test func `Tunnels an import left out are remembered and named, and the app and the zip are then kept`() throws {
        var progress = IOSMigrationProgress(existing: [])
        progress.leaveOut(["Office", "Cabin"]); progress.leaveOut(["Office"])
        let decoded = try JSONDecoder().decode(IOSMigrationProgress.self, from: JSONEncoder().encode(progress))
        #expect(decoded.leftOut == ["Office", "Cabin"])
        #expect(decoded.stillLeftOut(knownNames: ["Home", "Cabin"]) == ["Office"], "added in a second import")
        let message = PlatformStrings.migrationCleanupMessage(tested: ["Home"], leftOut: ["Office"])
        #expect(message.contains("Home") && message.contains("Not added to WGEX: Office."))
        #expect(message.contains(PlatformStrings.migrationCleanupKeep) && !message.contains(PlatformStrings.migrationCleanupFiles))
        progress.finishLater(); progress.leaveOut(["Garage"])
        #expect(progress.leftOut == ["Office", "Cabin", "Garage"], "a tunnel left out while setup waits is part of the move")
        progress.resume(); progress.complete(); progress.leaveOut(["Later"])
        #expect(!progress.leftOut.contains("Later"), "an import after setup is not part of the move")
    }

    @Test func `The suggestion promises no automatic rollback`() {
        let message = PlatformStrings.migrationCleanupMessage(tested: ["Home"], leftOut: [])
        #expect(PlatformStrings.migrationCleanupBody.contains("can't undo") && message.contains("private keys"))
        #expect(!message.lowercased().contains("automatic"))
    }

    // MARK: Stable controls

    @Test func `Only the migration steps carry Finish Later and Stop Migration`() {
        #expect(IOSOnboardingStep.allCases.filter(\.isMigrationStep) == [.bringTunnels, .turnOffWireGuard, .killSwitch])
        #expect(PlatformStrings.migrationFinishLater == "Finish Later" && PlatformStrings.migrationStop == "Stop Migration")
        #expect(IOSOnboardingStep(name: IOSOnboardingStep.killSwitch.name) == .killSwitch)
    }
}
