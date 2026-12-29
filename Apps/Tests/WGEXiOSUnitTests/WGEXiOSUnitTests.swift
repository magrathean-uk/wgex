// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import SwiftUI
import Synchronization
import Testing
@testable import WGEX
import WGEXCore
import WGEXProfileStore
import WGEXUI

@MainActor
private struct WGEXiOSUnitTests {
    @Test(arguments: FakeScenario.allCases)
    func `scenario argument selects only known cases`(_ scenario: FakeScenario) {
        #expect(FakeScenario.parse(arguments: ["app", "-WGEXFakeScenario", scenario.rawValue]) == scenario)
    }

    @Test(arguments: [[], ["-WGEXFakeScenario"], ["-WGEXFakeScenario", "bogus"]])
    func `missing and malformed scenarios are ignored`(_ arguments: [String]) {
        #expect(FakeScenario.parse(arguments: arguments) == nil)
    }

    @Test
    func `device without launch flag leaves protection unknown`() {
        let model = AppModel(arguments: [], simulator: false, environment: [:])
        #expect(!model.usesFakeBackend)
        #expect(model.status.protection == .unknown)
    }

    @Test(arguments: [true, false])
    func `fake launch flag and simulator compose isolated stores`(_ simulator: Bool) {
        let first = AppModel(arguments: ["-WGEXFakeBackend"], simulator: simulator)
        let second = AppModel(arguments: ["-WGEXFakeBackend"], simulator: simulator)
        #expect(first.backend != nil)
        #expect(first.usesFakeBackend)
        #expect(first.container != second.container)
        #expect(first.onDemand == .off)
        #expect(!first.protection.ios.includeAllNetworks)
    }

    @Test(arguments: [true, false])
    func `appearance overrides require a fake session`(_ simulator: Bool) {
        let model = AppModel(arguments: ["-WGEXAppearance", "dark", "-WGEXFakeBackend"], simulator: simulator)
        #expect(model.appearanceOverride == .dark)
        let real = AppModel(arguments: ["-WGEXAppearance", "dark"], simulator: simulator, environment: [:])
        #expect(real.appearanceOverride == nil)
    }

    @Test
    func `paste review stores only after confirmation and supports deletion`() async throws {
        let model = AppModel(arguments: ["-WGEXFakeBackend"], simulator: true)
        defer { try? FileManager.default.removeItem(at: model.container) }
        model.prepareFixture()
        #expect(model.review != nil)
        #expect(model.profiles.isEmpty)
        await model.confirmImport()
        let profile = try #require(model.profiles.first)
        #expect(model.review == nil)
        #expect(try await model.store.list().count == 1)
        await model.toggleConnection()
        let updates = try #require(model.backend).statusUpdates()
        var iterator = updates.makeAsyncIterator()
        #expect(await iterator.next()?.protection == .protected)
        await model.deleteProfiles(at: IndexSet(integer: 0))
        #expect(model.profiles.isEmpty)
        #expect(try await model.store.list().isEmpty)
        #expect(profile.name == "Imported tunnel")
    }
}

// The fake backend links only into Debug and Lab builds; Release never imports WGEXTesting.
#if DEBUG || WGEX_LAB_BUILD
    import WGEXNEClient
    import WGEXTesting
    import WGEXUI

    /// Apply progress around the backend's install, which returns only once the edit has finished applying (M06-T02).
    @MainActor @Suite(.serialized)
    private struct IOSTunnelApplyTests {
        private struct Rig {
            let model: AppModel
            let fake: FakeTunnelBackend
            let gate: InstallGate
            let runner: Task<Void, Never>
        }

        private func rig(_ names: [String] = ["Home"]) async throws -> Rig {
            let (model, fake, runner) = try await TunnelListSupport.rig(names)
            let gate = InstallGate(fake: fake)
            model.installProfile = { try await gate.install($0) }
            return Rig(model: model, fake: fake, gate: gate, runner: runner)
        }

        private func finish(_ rig: Rig) async {
            await rig.gate.open()
            await TunnelListSupport.finish(rig.model, rig.runner)
        }

        private func move(_ rig: Rig, to phase: TunnelPhase) async throws {
            var next = rig.fake.currentStatus
            next.phase = phase
            next.protection = AppModel.isActive(phase) ? .protected : .blocked
            rig.fake.publish(next)
            try await TunnelListSupport.until { rig.model.status.phase == phase }
        }

        /// Starts Home, then saves an edit of it whose install the gate holds; the edit's task is returned.
        private func editRunning(_ rig: Rig, name: String = "Home renamed", start: Bool = true) async throws -> Task<Void, Never> {
            let model = rig.model
            let home = try #require(model.profiles.first)
            if start {
                await model.setTunnel(home.id, on: true)
                try await TunnelListSupport.until { model.status.phase == .active(Generation(rawValue: 1)) }
            }
            await model.openEditor(home)
            let editor = try #require(model.editor)
            var renamed = try editor.validatedProfile()
            renamed.name = name
            let held = await rig.gate.waiting
            let edit = Task { _ = await model.commitEdit(renamed, model: editor) }
            try await TunnelListSupport.eventually { await rig.gate.waiting == held + 1 }
            #expect(model.applyingProfileID == home.id)
            return edit
        }

        @Test
        func `progress stays through a delayed restart until the install confirms the reconnect`() async throws {
            let rig = try await rig()
            let model = rig.model
            let home = try #require(model.profiles.first).id
            let edit = try await editRunning(rig)
            // The restart's own disconnect is expected; no window of any length ends the progress.
            try await move(rig, to: .stopping(Generation(rawValue: 1), reason: .userRequested))
            try await move(rig, to: .idle)
            try await Task.sleep(for: .milliseconds(400))
            #expect(model.applyingProfileID == home)
            #expect(model.operationMessage == nil)
            try await move(rig, to: .preparing(Generation(rawValue: 2)))
            try await move(rig, to: .active(Generation(rawValue: 2)))
            try await Task.sleep(for: .milliseconds(400))
            #expect(model.applyingProfileID == home)
            await rig.gate.release()
            await edit.value
            #expect(model.applyingProfileID == nil)
            #expect(model.operationMessage == nil)
            #expect(model.isTunnelOn(home))
            #expect(model.profiles.first?.name == "Home renamed")
            await finish(rig)
        }

        @Test
        func `an in-place apply that never leaves active ends only when its install returns`() async throws {
            let rig = try await rig()
            let model = rig.model
            let home = try #require(model.profiles.first).id
            let edit = try await editRunning(rig)
            try await Task.sleep(for: .milliseconds(400))
            #expect(model.applyingProfileID == home)
            await rig.gate.release()
            await edit.value
            #expect(model.applyingProfileID == nil)
            #expect(model.operationMessage == nil)
            await finish(rig)
        }

        @Test
        func `a reconnect failure ends the progress with its message`() async throws {
            let rig = try await rig()
            let model = rig.model
            let home = try #require(model.profiles.first).id
            let edit = try await editRunning(rig)
            try await move(rig, to: .idle)
            #expect(model.applyingProfileID == home)
            #expect(model.operationMessage == nil)
            await rig.gate.release(throwing: NEManagerClient.reconnectFailure)
            await edit.value
            #expect(model.applyingProfileID == nil)
            #expect(model.operationMessage == IOSEditFeedback.reconnectFailed("Home"))
            #expect(model.profiles.first?.name == "Home")
            await finish(rig)
        }

        @Test
        func `the deadline reports an unconfirmed outcome and a late completion keeps it`() async throws {
            let rig = try await rig()
            let model = rig.model
            model.applyDeadline = .milliseconds(300)
            let edit = try await editRunning(rig)
            try await move(rig, to: .idle)
            try await TunnelListSupport.until { model.applyingProfileID == nil }
            let unconfirmed = IOSEditFeedback.unconfirmed("Home")
            #expect(model.operationMessage == unconfirmed)
            // Only the progress ended: the edit is still in flight, so nothing else may write.
            #expect(model.isBusy)
            let home = try #require(model.profiles.first).id
            #expect(await !model.saveProtection(ProtectionPolicy(ipv6Policy: .tunnel), for: home))
            #expect(model.operationMessage == IOSEditFeedback.busy)
            await model.deleteProfiles(at: IndexSet(integer: 0))
            #expect(model.profiles.count == 1)
            #expect(model.operationMessage?.contains("could not be deleted") == true)
            await rig.gate.release()
            await edit.value
            #expect(!model.isBusy)
            #expect(model.applyingProfileID == nil)
            // The late result is reported too, naming the tunnel and that the edit was saved.
            #expect(model.operationMessage == IOSEditFeedback.savedAfterWaiting("Home renamed"))
            await finish(rig)
        }

        @Test
        func `a switch to another tunnel interrupts the apply`() async throws {
            let rig = try await rig(["Home", "Office"])
            let model = rig.model
            let office = model.profiles[1].id
            let edit = try await editRunning(rig)
            var external = rig.fake.currentStatus
            external.phase = .active(Generation(rawValue: 9))
            external.protection = .protected
            external.activeProfileID = office
            rig.fake.publish(external)
            try await TunnelListSupport.until { model.applyingProfileID == nil }
            let interrupted = IOSEditFeedback.interrupted("Home")
            #expect(model.operationMessage == interrupted)
            #expect(model.isTunnelOn(office))
            // The backend's install ends as cancelled afterwards; the outcome already shown stays.
            await rig.gate.release(throwing: TunnelError.cancelled)
            await edit.value
            #expect(model.applyingProfileID == nil)
            #expect(model.operationMessage == interrupted)
            await finish(rig)
        }

        @Test
        func `a cancelled install shows the interrupted outcome`() async throws {
            let rig = try await rig()
            let model = rig.model
            let edit = try await editRunning(rig)
            await rig.gate.release(throwing: TunnelError.cancelled)
            await edit.value
            #expect(model.applyingProfileID == nil)
            #expect(model.operationMessage == IOSEditFeedback.interrupted("Home"))
            await finish(rig)
        }

        @Test
        func `a failure names the tunnel by its list name and a repository rollback says not saved`() {
            // Not saved: the list still shows the old name, so the message uses it.
            #expect(AppModel.editFailureMessage(for: TunnelError.cancelled, name: "Home", rolledBack: false) == IOSEditFeedback
                .interrupted("Home"))
            #expect(AppModel.editFailureMessage(for: TunnelError.timedOut, name: "Home", rolledBack: false) == IOSEditFeedback
                .unconfirmed("Home"))
            // The repository rolls back every error, so a cancelled or timed-out install is a known "not saved".
            let notSaved = IOSEditFeedback.notSavedAfterWaiting("Home", reason: IOSEditFeedback.rolledBack)
            #expect(AppModel.editFailureMessage(for: TunnelError.cancelled, name: "Home", rolledBack: true) == notSaved)
            #expect(AppModel.editFailureMessage(for: CancellationError(), name: "Home", rolledBack: true) == notSaved)
            #expect(AppModel.editFailureMessage(for: TunnelError.timedOut, name: "Home", rolledBack: true) == notSaved)
            // A reconnect failure and plain rejections keep their own text on either path.
            #expect(AppModel.editFailureMessage(for: NEManagerClient.reconnectFailure, name: "Home", rolledBack: true) == IOSEditFeedback
                .reconnectFailed("Home"))
            #expect(AppModel.editFailureMessage(for: TunnelError.backendUnavailable, name: "Home", rolledBack: true) == IOSEditFeedback
                .notSaved("Home"))
            #expect(AppModel.editFailureMessage(for: TunnelError.backendUnavailable, name: "Home", rolledBack: false) == IOSEditFeedback
                .notSaved("Home"))
        }

        @Test
        func `a late rejection after the deadline reports that the edit was not saved`() async throws {
            let rig = try await rig()
            let model = rig.model
            model.applyDeadline = .milliseconds(300)
            let edit = try await editRunning(rig)
            try await TunnelListSupport.until { model.applyingProfileID == nil }
            #expect(model.operationMessage == IOSEditFeedback.unconfirmed("Home"))
            await rig.gate.release(throwing: TunnelError.backendUnavailable)
            await edit.value
            #expect(!model.isBusy)
            #expect(model.operationMessage == IOSEditFeedback.notSaved("Home"))
            #expect(model.profiles.first?.name == "Home")
            await finish(rig)
        }

        @Test
        func `a late cancellation after the deadline keeps the unconfirmed message`() async throws {
            let rig = try await rig()
            let model = rig.model
            model.applyDeadline = .milliseconds(300)
            let edit = try await editRunning(rig)
            try await TunnelListSupport.until { model.applyingProfileID == nil }
            await rig.gate.release(throwing: TunnelError.cancelled)
            await edit.value
            #expect(!model.isBusy)
            #expect(model.operationMessage == IOSEditFeedback.unconfirmed("Home"))
            await finish(rig)
        }

        @Test
        func `a protection change on a running tunnel waits for a restart, which installs and starts it again`() async throws {
            let rig = try await rig()
            let model = rig.model
            let home = try #require(model.profiles.first).id
            await model.setTunnel(home, on: true)
            try await TunnelListSupport.until { model.status.phase == .active(Generation(rawValue: 1)) }
            #expect(await model.saveProtection(IOSMigrationKillSwitch.armed(model.protection), for: home))
            #expect(model.protectionRestartID == home)
            await rig.gate.open()
            await model.restartTunnel(home)
            #expect(model.protectionRestartID == nil)
            #expect(model.operationMessage == nil)
            #expect(!model.isBusy)
            let calls = rig.fake.calls
            #expect(calls.contains(.stop(home)))
            #expect(calls.filter { $0 == .start(home, transport: nil) }.count == 2)
            await finish(rig)
        }

        @Test
        func `a restart that cannot stop the tunnel says so and keeps the restart offer`() async throws {
            let rig = try await rig()
            let model = rig.model
            let home = try #require(model.profiles.first).id
            await model.setTunnel(home, on: true)
            try await TunnelListSupport.until { model.status.phase == .active(Generation(rawValue: 1)) }
            #expect(await model.saveProtection(IOSMigrationKillSwitch.armed(model.protection), for: home))
            rig.fake.faults.arm("stop", error: TunnelError.backendUnavailable)
            await model.restartTunnel(home)
            #expect(model.operationMessage == IOSEditFeedback.restartFailed("Home"))
            #expect(model.protectionRestartID == home)
            #expect(!model.isBusy)
            await finish(rig)
        }
    }

    private extension IOSTunnelApplyTests {
        @Test
        func `a restart is refused while another change is in progress`() async throws {
            let rig = try await rig()
            let model = rig.model
            let home = try #require(model.profiles.first).id
            let edit = try await editRunning(rig)
            #expect(model.isBusy)
            await model.restartTunnel(home)
            #expect(model.operationMessage == IOSEditFeedback.busy)
            await rig.gate.release()
            await edit.value
            await finish(rig)
        }

        @Test
        func `the deadline releases the editor that is waiting for its save`() async throws {
            let rig = try await rig()
            let model = rig.model
            model.applyDeadline = .milliseconds(500)
            let home = try #require(model.profiles.first)
            await model.setTunnel(home.id, on: true)
            try await TunnelListSupport.until { model.status.phase == .active(Generation(rawValue: 1)) }
            await model.openEditor(home)
            let editor = try #require(model.editor)
            editor.draft.name = "Home renamed"
            // The form's own save, which waits for the model's answer.
            let form = Task {
                _ = try? await editor.save { profile, secrets in try await model.saveEditor(profile, secrets: secrets) }
            }
            try await TunnelListSupport.eventually { await rig.gate.waiting == 1 }
            try await TunnelListSupport.until { !editor.isSaving }
            let unconfirmed = IOSEditFeedback.unconfirmed("Home")
            #expect(editor.saveStage == .unconfirmed(unconfirmed))
            #expect(editor.isDirty)
            #expect(model.isBusy)
            #expect(await rig.gate.waiting == 1, "the install has not returned")
            await rig.gate.release()
            await form.value
            try await TunnelListSupport.until { !model.isBusy }
            #expect(model.operationMessage == IOSEditFeedback.savedAfterWaiting("Home renamed"))
            #expect(editor.saveStage == .unconfirmed(unconfirmed))
            await finish(rig)
        }

        @Test
        func `a late completion never clears a newer edit`() async throws {
            let rig = try await rig()
            let model = rig.model
            let home = try #require(model.profiles.first).id
            let first = try await editRunning(rig, name: "Home first")
            let second = try await editRunning(rig, name: "Home second", start: false)
            await rig.gate.release(keepHolding: true)
            await first.value
            #expect(model.applyingProfileID == home)
            #expect(model.operationMessage == nil)
            await rig.gate.release()
            await second.value
            #expect(model.applyingProfileID == nil)
            #expect(model.operationMessage == nil)
            #expect(model.profiles.first?.name == "Home second")
            await finish(rig)
        }
    }

    /// Holds each install until the test releases it, then hands it to the fake or throws. Once opened, installs pass
    /// straight through (the rollback install after a failure, the rig's teardown).
    internal actor InstallGate {
        private let fake: FakeTunnelBackend
        private var held: [CheckedContinuation<(any Error & Sendable)?, Never>] = []
        private var holding = true

        internal init(fake: FakeTunnelBackend) {
            self.fake = fake
        }

        internal var waiting: Int {
            held.count
        }

        internal func install(_ profile: TunnelProfile) async throws {
            if holding, let error = await withCheckedContinuation({ held.append($0) }) {
                throw error
            }
            try await fake.install(profile)
        }

        /// Releases the oldest held install.
        internal func release(throwing error: (any Error & Sendable)? = nil, keepHolding: Bool = false) {
            holding = keepHolding
            guard !held.isEmpty else { return }
            held.removeFirst().resume(returning: error)
        }

        internal func open() {
            holding = false
            for continuation in held {
                continuation.resume(returning: nil)
            }
            held.removeAll()
        }
    }

#endif
