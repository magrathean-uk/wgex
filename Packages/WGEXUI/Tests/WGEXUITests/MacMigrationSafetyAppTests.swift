// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    @testable import WGEXUI

    /// App-side proofs for the review's blocker and should-fix items: nothing connects during setup's import (B1), the
    /// kill-switch save leaves an open editor alone (S4), and an unfinished migration comes back (S7).
    @MainActor @Suite(.timeLimit(.minutes(3)))
    private struct MacMigrationSafetyAppTests {
        private struct Rig {
            let app: MacAppModel
            let backend: FakeTunnelBackend
            let root: URL
        }

        private func rig() -> Rig {
            let root = MacWorkflowTests.scratch()
            let persistence = MacPersistence(container: root, simulated: true)
            let secrets = InMemorySecretStore()
            let backend = FakeTunnelBackend()
            let service = FakeServiceController(initial: .enabled)
            let shell = MacShellModel(
                dependencies: MacShellDependencies(backend: backend, service: service, simulated: true), status: .idle,
            )
            let repository = MacProfileRepository(container: root, store: persistence.store, secrets: secrets)
            let app = MacAppModel(composition: MacAppComposition(
                persistence: persistence, secretStore: secrets, daemon: nil, shell: shell, repository: repository, fakeService: service,
            ), preferencesLoader: nil, applyDockPolicy: { _ in })
            return Rig(app: app, backend: backend, root: root)
        }

        /// Imports one reviewed tunnel the way the review sheet's primary button does, asking to connect.
        private func importAndConnect(_ rig: Rig) async throws -> TunnelProfile {
            let parsed = try EditorFixtures.parsed("single-peer-full-tunnel")
            let review = ImportReviewModel(parsed: consume parsed)
            var task: Task<Void, Never>?
            #expect(review.confirm { profile, secrets in
                task = try rig.app.confirmImport(profile, secrets: secrets, connect: true, replacing: nil)
            })
            await task?.value
            return try #require(rig.app.shell.profiles.first { $0.id == review.profile.id })
        }

        private static let fixture = EditorFixtures.root.appendingPathComponent("conf/ipv6-dual-stack.conf")

        /// Imports one file through the import session and Add All, as the review list does; nothing connects.
        private func importFile(_ rig: Rig, name: String) async throws -> TunnelProfile {
            let directory = rig.root.appendingPathComponent("files", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let url = directory.appendingPathComponent(name)
            try Data(contentsOf: Self.fixture).write(to: url)
            rig.app.importURLs([url])
            await rig.app.importSession.task?.value
            await rig.app.confirmAllImports()?.value
            return try #require(rig.app.shell.profiles.last)
        }

        // MARK: B1

        @Test func `an import during setup never connects, whichever way the migration is open`() async throws {
            for open in ["hand-over", "run"] {
                let rig = rig()
                defer { try? FileManager.default.removeItem(at: rig.root) }
                if open == "hand-over" { rig.app.setupResumesAfterImport = true } else { rig.app.shell.beginMigrationRun() }
                #expect(rig.app.setupImportHolds)
                let saved = try await importAndConnect(rig)
                #expect(!rig.backend.calls.contains(.start(saved.id, transport: nil)), Comment(rawValue: open))
                #expect(rig.app.shell.activeProfileID == nil, Comment(rawValue: open))
                #expect(rig.app.shell.profiles.map(\.id) == [saved.id], "the tunnel is added")
            }
        }

        @Test func `outside the migration the same import still connects`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            #expect(!rig.app.setupImportHolds)
            let saved = try await importAndConnect(rig)
            #expect(rig.backend.calls.contains(.start(saved.id, transport: nil)))
        }

        @Test func `during setup the review offers only Add, and elsewhere it still offers Add and Activate`() throws {
            let parsed = try EditorFixtures.parsed("single-peer-full-tunnel")
            let review = ImportReviewModel(parsed: consume parsed)
            #expect(MacImportAction.actions(for: review, addOnly: true) == .init(plain: nil, primary: MacStrings.add, activates: false))
            #expect(MacImportAction.actions(for: review) == .init(
                plain: MacStrings.add, primary: MacStrings.addAndActivate, activates: true,
            ))
        }

        @Test func `during setup a running tunnel's replacement offers Replace only, never Replace and Restart`() throws {
            let first = try ImportReviewModel(parsed: EditorFixtures.parsed("single-peer-full-tunnel"))
            let existing = first.profile
            let review = try ImportReviewModel(parsed: EditorFixtures.parsed("single-peer-full-tunnel"), existingProfiles: [existing])
            review.name = existing.name
            review.setReplacing(true)
            review.isRunning = { _ in true }
            let name = try #require(review.replacementName)
            #expect(review.replacementRestartsTunnel)
            #expect(MacImportAction.actions(for: review, addOnly: true)
                == .init(plain: nil, primary: MacStrings.replaceAction(name), activates: false))
            // Outside setup the restart button is still the way to replace a running tunnel.
            #expect(MacImportAction.actions(for: review).primary == MacStrings.replaceAndRestartAction(name))
        }

        // MARK: S4

        @Test func `the kill-switch save leaves an open editor and its unsaved edits alone`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let app = rig.app
            let migrated = try await importAndConnect(rig)
            app.openNewProfile()
            let blank = try #require(app.editor)
            blank.draft.name = "Blank"
            try await blank.save(using: app.saveEditor)
            let other = try #require(app.shell.profiles.first { $0.name == "Blank" })
            // The user opens an edit of the other tunnel and types.
            let editor = try await ProfileEditorModel(
                profile: other, secrets: app.storedSecrets(other), allowsIncomplete: true,
            )
            app.editor = editor
            editor.draft.name = "Typed but not saved"
            #expect(await app.applyKillSwitch(to: migrated.id) == .saved)
            #expect(app.editor === editor)
            #expect(editor.draft.name == "Typed but not saved" && editor.isDirty)
            #expect(try await app.profileStore.load(migrated.id).protection.killSwitch)
            #expect(app.shell.profiles.first { $0.id == other.id }?.protection.killSwitch == false)
        }

        @Test func `with the editor open on the migrated tunnel the save waits and nothing is written`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let app = rig.app
            let migrated = try await importAndConnect(rig)
            let editor = try await ProfileEditorModel(
                profile: migrated, secrets: app.storedSecrets(migrated), allowsIncomplete: true,
            )
            app.editor = editor
            #expect(await app.applyKillSwitch(to: migrated.id) == .deferred)
            #expect(try await !app.profileStore.load(migrated.id).protection.killSwitch)
            #expect(app.editor === editor)
            app.closeEditor()
            #expect(await app.applyKillSwitch(to: migrated.id) == .saved)
            #expect(try await app.profileStore.load(migrated.id).protection.killSwitch)
        }

        @Test func `the kill-switch save waits while a connect, a restart or a switch is in flight`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let app = rig.app
            let migrated = try await importAndConnect(rig)
            for change in ["connect", "pending", "busy"] {
                switch change {
                case "connect": app.shell.connectionRequestInFlight = true
                case "pending": app.shell.pendingAction = .connecting(migrated.id)
                default: app.shell.busy = true
                }
                #expect(await app.applyKillSwitch(to: migrated.id) == .deferred, Comment(rawValue: change))
                #expect(try await !app.profileStore.load(migrated.id).protection.killSwitch, Comment(rawValue: change))
                app.shell.connectionRequestInFlight = false; app.shell.pendingAction = nil; app.shell.busy = false
            }
            #expect(await app.applyKillSwitch(to: migrated.id) == .saved)
        }

        // MARK: S2/S4 leftover: an editor opened while the save is in flight

        @Test func `an editor opened before the kill-switch save landed does not turn blocking back off`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let app = rig.app
            let migrated = try await importAndConnect(rig)
            // The editor is built from the profile as it was (blocking off), the save lands, then the editor is shown.
            let stale = try await ProfileEditorModel(
                profile: migrated, secrets: app.storedSecrets(migrated), allowsIncomplete: true,
            )
            #expect(await app.applyKillSwitch(to: migrated.id) == .saved)
            app.editor = stale
            stale.draft.name = "Renamed"
            try await stale.save(using: app.saveEditor)
            let stored = try await app.profileStore.load(migrated.id)
            #expect(stored.name == "Renamed", "the user's own edit is kept")
            #expect(stored.protection.killSwitch, "the saved kill switch is reloaded before the editor's save")
        }

        @Test func `an editor save waits for a protection save that is still writing`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let app = rig.app
            let migrated = try await importAndConnect(rig)
            let stale = try await ProfileEditorModel(
                profile: migrated, secrets: app.storedSecrets(migrated), allowsIncomplete: true,
            )
            app.editor = stale
            app.protectionSavesInFlight = 1 // a save is writing
            func endProtectionSave() {
                app.protectionSavesInFlight = 0
                let waiting = app.protectionSaveWaiters
                app.protectionSaveWaiters = []
                for waiter in waiting { waiter.resume() }
            }
            // Also when a step below fails, so that no editor save is left suspended.
            defer { endProtectionSave() }
            var finished = false
            let saving = Task { @MainActor in
                stale.draft.name = "Renamed"
                try await stale.save(using: app.saveEditor)
                finished = true
            }
            for _ in 0 ..< 500 where app.protectionSaveWaiters.isEmpty && !finished {
                try await Task.sleep(for: .milliseconds(10))
            }
            try #require(app.protectionSaveWaiters.count == 1, "the editor's save waits for the protection save")
            #expect(!finished)
            var updated = migrated
            updated.protection.killSwitch = true
            try await app.profileStore.save(updated)
            app.shell.profiles = app.shell.profiles.map { $0.id == migrated.id ? updated : $0 }
            endProtectionSave()
            try await saving.value
            #expect(finished)
            let stored = try await app.profileStore.load(migrated.id)
            #expect(stored.name == "Renamed")
            #expect(stored.protection.killSwitch, "the editor's save took the stored value")
        }

        @Test func `an editor that opened on the saved value and turned blocking off on purpose keeps its choice`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let app = rig.app
            let migrated = try await importAndConnect(rig)
            #expect(await app.applyKillSwitch(to: migrated.id) == .saved)
            let saved = try #require(app.shell.profiles.first { $0.id == migrated.id })
            let editor = try await ProfileEditorModel(
                profile: saved, secrets: app.storedSecrets(saved), allowsIncomplete: true,
            )
            app.editor = editor
            editor.draft.protection.killSwitch = false
            try await editor.save(using: app.saveEditor)
            #expect(try await !app.profileStore.load(migrated.id).protection.killSwitch)
        }

        // MARK: Stop Migration (c)

        @Test func `after Stop Migration an ordinary import connects again and the tunnels stay`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let app = rig.app
            app.shell.beginMigrationRun()
            let kept = try await importFile(rig, name: "home.conf")
            #expect(app.setupImportHolds)
            app.shell.stopMigration()
            #expect(!app.setupImportHolds)
            #expect(app.shell.profiles.map(\.id) == [kept.id], "what was imported stays")
            let later = try await importAndConnect(rig)
            #expect(rig.backend.calls.contains(.start(later.id, transport: nil)), "not add-only any more")
            #expect(app.shell.preferences.migration.firstConnectIDs.isEmpty)
        }

        @Test func `a launch no longer forces an unfinished migration back, and an import from the menu leaves setup closed`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let app = rig.app
            app.shell.preferences.onboardingComplete = true
            app.shell.beginMigrationRun()
            _ = try await importFile(rig, name: "home.conf")
            app.shell.moveSetup(to: .turnOffWireGuard)
            app.shell.showsOnboarding = false
            app.presentInitialOnboarding()
            #expect(!app.shell.showsOnboarding && app.shell.migrationSetupUnfinished)
            app.routeWindow(.importTunnel)
            app.keepImportSources()
            app.importSheetDismissed()
            #expect(!app.shell.showsOnboarding, "only setup's own hand-over comes back")
            app.routeWindow(.setup)
            #expect(app.shell.showsOnboarding && app.shell.onboardingStep == .turnOffWireGuard)
        }

        // MARK: S7
    }

    private extension MacMigrationSafetyAppTests {
        @Test func `the tunnels imported during an unfinished run count as migrated, and setup is reopened by its route`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let app = rig.app
            app.shell.preferences.onboardingComplete = true
            app.shell.beginMigrationRun()
            let saved = try await importFile(rig, name: "home.conf")
            #expect(app.shell.migration.importedIDs == [saved.id])
            #expect(app.shell.preferences.migration.setupImportedIDs == [saved.id])
            app.shell.moveSetup(to: .turnOffWireGuard)
            // Setup is gone from the screen (as after a quit and relaunch); setup was completed at the service step.
            app.shell.showsOnboarding = false
            app.shell.migration.restore(ids: [], names: [], killSwitch: false)
            app.routeWindow(.setup)
            #expect(app.shell.showsOnboarding && app.shell.onboardingStep == .turnOffWireGuard)
            #expect(app.shell.migration.importedIDs == [saved.id])
        }

        @Test func `setup's own hand-over returns after the import closes`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let app = rig.app
            app.shell.beginMigrationRun()
            _ = try await importFile(rig, name: "home.conf")
            app.shell.moveSetup(to: .killSwitch)
            app.shell.showsOnboarding = true
            app.chooseMigrationFiles()
            #expect(!app.shell.showsOnboarding)
            // The import sheet's Trash offer ends and the sheet goes: setup comes back, as the user left it from setup.
            app.keepImportSources()
            app.importSheetDismissed()
            // A resume lands on "Turn off WireGuard" (never on the protection step without a fresh look).
            #expect(app.shell.showsOnboarding && app.shell.onboardingStep == .turnOffWireGuard)
        }

        // MARK: N5

        @Test func `the watch task does not keep the app model alive`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            weak var weakApp: MacAppModel?
            // Kept past the model, which never cancels it: the check is made while the task still observes.
            var watcher: Task<Void, Never>?
            do {
                let app = MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
                weakApp = app
                app.startMigrationWatching()
                watcher = app.migrationTask
                await Task.yield()
            }
            for _ in 0 ..< 200 where weakApp != nil { await Task.yield() }
            #expect(weakApp == nil)
            let observing = try #require(watcher)
            observing.cancel()
            await observing.value
        }
    }
#endif
