// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// An unfinished migration comes back (S5, S7), and the watcher and the notices stay true (S1, S6, N3).
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacMigrationResumeTests {
        private func shell(preferences: MacPreferences = MacPreferences(), profiles: [TunnelProfile] = []) -> MacShellModel {
            MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: profiles, preferences: preferences,
            )
        }

        /// Setup open on a migration step with one tunnel imported and the kill-switch choice made.
        private func midMigration(on step: MacOnboardingStep) -> (MacShellModel, UUID) {
            let id = UUID()
            let shell = MigrationTestScan.shell(path: [id])
            shell.setKillSwitchChoice(true)
            shell.showsOnboarding = true
            shell.moveSetup(to: step)
            return (shell, id)
        }

        private func relaunched(from shell: MacShellModel) throws -> MacShellModel {
            let stored = try JSONDecoder().decode(MacPreferences.self, from: JSONEncoder().encode(shell.preferences))
            return self.shell(preferences: stored, profiles: shell.profiles)
        }

        // MARK: Progress is saved

        @Test func `the step, the imports and the choice are saved as the run goes`() {
            let (shell, id) = midMigration(on: .killSwitch)
            let record = shell.preferences.migration
            #expect(record.setupStep == "killSwitch")
            #expect(record.setupImportedIDs == [id])
            #expect(record.setupImportedNames == shell.migration.importedNames)
            #expect(record.setupKillSwitchChoice)
            #expect(shell.migrationSetupUnfinished)
        }

        @Test func `a run that imported nothing is not unfinished, and Done and Skip close a run`() {
            let empty = MigrationTestScan.shell()
            #expect(empty.migrationRunActive && !empty.migrationSetupUnfinished)
            empty.skipBringingTunnels()
            #expect(!empty.migrationRunActive && empty.onboardingStep == .addTunnel)
            let (done, id) = midMigration(on: .killSwitch)
            done.finishMigrationSetup()
            #expect(!done.migrationRunActive && !done.migrationSetupUnfinished)
            #expect(done.preferences.migration.setupImportedIDs.isEmpty)
            #expect(done.preferences.migration.firstConnectIDs == [id])
            #expect(!done.resumeMigrationSetup())
        }

        // MARK: Relaunch and route away

        @Test func `after a relaunch setup comes back on the saved step with the imports and the choice`() throws {
            let (before, id) = midMigration(on: .killSwitch)
            let after = try relaunched(from: before)
            #expect(!after.showsOnboarding && after.migration.importedIDs.isEmpty)
            #expect(after.resumeMigrationSetup())
            #expect(after.showsOnboarding)
            // The protection step is only reached through a fresh look at WireGuard, so a resume lands one step earlier.
            #expect(after.onboardingStep == .turnOffWireGuard && after.migration.turnOffState == .notChecked)
            #expect(after.preferences.migration.setupStep == "turnOffWireGuard")
            #expect(after.migration.importedIDs == [id] && after.migration.importedNames == before.migration.importedNames)
            #expect(after.migration.killSwitchChoice)
            // Done from the resumed step hands the tunnel to the first-connect step, as in an uninterrupted run.
            after.finishMigrationSetup()
            #expect(after.preferences.migration.firstConnectIDs == [id] && after.preferences.migration.killSwitchPending == [id])
        }

        @Test func `an import before setup is resumed keeps the earlier imports and the choice`() throws {
            let (before, first) = midMigration(on: .killSwitch)
            let after = try relaunched(from: before)
            let second = TunnelProfile(name: "Later")
            after.profiles.append(second)
            after.recordMigrationImport(id: second.id, name: second.name)
            after.recordMigrationImport(id: second.id, name: second.name)
            #expect(!after.showsOnboarding)
            #expect(after.preferences.migration.setupImportedIDs == [first, second.id])
            #expect(after.preferences.migration.setupImportedNames == before.migration.importedNames + [second.name])
            #expect(after.preferences.migration.setupKillSwitchChoice)
            #expect(after.resumeMigrationSetup())
            after.finishMigrationSetup()
            #expect(after.preferences.migration.firstConnectIDs == [first, second.id])
            #expect(after.preferences.migration.killSwitchPending == [first, second.id])
            // A new run starts from nothing.
            after.beginMigrationRun()
            #expect(after.migration.importedIDs.isEmpty && !after.migration.killSwitchChoice)
        }

        @Test func `the menu routes open their own pages and never take the window into setup`() throws {
            for entry in [MacWindowEntryPoint.manageTunnels, .about, .settings] {
                let (shell, _) = midMigration(on: .turnOffWireGuard)
                shell.routeWindow(entry)
                #expect(!shell.showsOnboarding, "\(entry)")
                #expect(shell.migrationSetupUnfinished, "\(entry): the run waits")
            }
            let (settings, _) = midMigration(on: .turnOffWireGuard)
            settings.routeWindow(.settings)
            #expect(settings.windowSelection == .settings(.general))
            let (about, _) = midMigration(on: .turnOffWireGuard)
            about.routeWindow(.about)
            #expect(about.windowSelection == .settings(.about))
            // After a relaunch too: nothing is forced on screen.
            let (before, _) = midMigration(on: .turnOffWireGuard)
            let after = try relaunched(from: before)
            after.routeWindow(.manageTunnels)
            #expect(!after.showsOnboarding && after.migrationSetupUnfinished)
        }

        @Test func `an unfinished run shows a banner and a menu row that reopen setup on the saved step`() throws {
            let (shell, _) = midMigration(on: .turnOffWireGuard)
            shell.showsOnboarding = false
            #expect(MacMigrationNotices(model: shell).showsFinishSetup && MacMigrationNotices(model: shell).showsAny)
            let row = try #require(MacMenuPresentation(model: shell).rows.first { $0.id == "finishSetup" })
            #expect(row.command == .finishSetup && row.enabled && row.title == MigrationCopy.finishSetup)
            shell.routeWindow(.setup)
            #expect(shell.showsOnboarding && shell.onboardingStep == .turnOffWireGuard)
            #expect(!MacMigrationNotices(model: shell).showsFinishSetup, "setup is on screen: no banner")
            #expect(!MacMenuPresentation(model: shell).rows.contains { $0.id == "finishSetup" })
            // Nothing unfinished, no banner and no row.
            let plain = MigrationTestScan.shell()
            plain.showsOnboarding = false
            #expect(!MacMigrationNotices(model: plain).showsFinishSetup)
            #expect(!MacMenuPresentation(model: plain).rows.contains { $0.id == "finishSetup" })
        }

        @Test func `the import route steps setup aside, and nothing else changes for a run with nothing imported`() {
            let (shell, _) = midMigration(on: .killSwitch)
            shell.routeWindow(.importTunnel)
            #expect(!shell.showsOnboarding && shell.migrationSetupUnfinished)
            let plain = MigrationTestScan.shell()
            plain.showsOnboarding = true
            plain.routeWindow(.manageTunnels)
            #expect(!plain.showsOnboarding, "nothing to resume: the window goes where it was asked")
            let finished = shell
            finished.finishMigrationSetup()
            finished.showsOnboarding = true
            finished.routeWindow(.manageTunnels)
            #expect(!finished.showsOnboarding)
        }

        @Test func `running setup again continues an unfinished run instead of resetting it`() {
            let (shell, id) = midMigration(on: .killSwitch)
            shell.routeWindow(.setup)
            #expect(shell.showsOnboarding && shell.onboardingStep == .turnOffWireGuard)
            #expect(shell.migration.importedIDs == [id] && shell.migration.killSwitchChoice)
            // Even when the run is walked through from the service step, an open run keeps its imports.
            shell.beginMigrationRun()
            #expect(shell.migration.importedIDs == [id] && shell.preferences.migration.setupImportedIDs == [id])
        }

        @Test func `running setup again after a finished run starts from nothing`() {
            let (shell, _) = midMigration(on: .killSwitch)
            shell.finishMigrationSetup()
            shell.routeWindow(.setup)
            #expect(shell.onboardingStep == .welcome)
            shell.onboardingStep = .backgroundService
            shell.beginMigrationRun()
            #expect(shell.migration.importedIDs.isEmpty && shell.migrationRunActive)
            #expect(shell.preferences.migration.firstConnectIDs.count == 1, "the finished run's tunnel still waits for its connection")
        }

        // MARK: A tunnel deleted in the meantime

        @Test func `a tunnel deleted during an unfinished run is no longer counted as imported`() async throws {
            let ids = [UUID(), UUID()]
            let shell = MigrationTestScan.shell(path: ids)
            shell.setKillSwitchChoice(true)
            shell.moveSetup(to: .turnOffWireGuard)
            shell.finishSetupLater()
            try await shell.deleteProfile(#require(shell.profiles.first))
            #expect(shell.profiles.map(\.id) == [ids[1]])
            #expect(shell.resumeMigrationSetup())
            #expect(shell.migration.importedIDs == [ids[1]] && shell.migration.importedNames.count == 1)
            #expect(shell.preferences.migration.setupImportedIDs == [ids[1]])
            shell.finishMigrationSetup()
            #expect(shell.preferences.migration.firstConnectIDs == [ids[1]])
            // Deleted after setup: nothing waits for its first connection or its kill switch any more.
            try await shell.deleteProfile(#require(shell.profiles.first))
            #expect(shell.preferences.migration.firstConnectIDs.isEmpty && shell.preferences.migration.killSwitchPending.isEmpty)
        }

        @Test func `deleting every imported tunnel ends the unfinished run`() async throws {
            let shell = MigrationTestScan.shell(path: [UUID()])
            shell.moveSetup(to: .turnOffWireGuard)
            shell.finishSetupLater()
            try await shell.deleteProfile(#require(shell.profiles.first))
            #expect(!shell.migrationRunActive && !shell.migrationSetupUnfinished && !shell.resumeMigrationSetup())
        }

        @Test func `a resume after a relaunch drops an import that is no longer in WGEX`() throws {
            let kept = UUID(), gone = UUID()
            let before = MigrationTestScan.shell(path: [kept, gone])
            before.moveSetup(to: .turnOffWireGuard)
            before.profiles.removeAll { $0.id == gone }
            let after = try relaunched(from: before)
            #expect(after.resumeMigrationSetup())
            #expect(after.migration.importedIDs == [kept] && after.migration.importedNames.count == 1)
        }

        // MARK: Watcher (S1, S6)

        @Test func `turning WireGuard off and checking again clears the warning the app-start look left`() async {
            let model = MacMigrationModel()
            model.tunnelWanted = { true }
            model.scan = { MigrationTestScan.scan(.tunnelActive, active: ["home"]) }
            await model.refreshWatch()
            #expect(model.returnWarning != nil)
            model.scan = { MigrationTestScan.scan(.clear) }
            await model.checkWireGuard()
            #expect(model.turnOffState == .clear)
            #expect(model.returnWarning == nil, "the setup check is the newest look")
        }

        @Test func `a dismissed warning shows again when WireGuard goes off and comes back`() async {
            let model = MacMigrationModel()
            model.tunnelWanted = { true }
            model.scan = { MigrationTestScan.scan(.tunnelActive, active: ["home"]) }
            await model.refreshWatch()
            model.dismissReturnWarning()
            #expect(model.returnWarning == nil)
            model.scan = { MigrationTestScan.scan(.clear) }
            await model.refreshWatch()
            model.scan = { MigrationTestScan.scan(.tunnelActive, active: ["home"]) }
            await model.refreshWatch()
            #expect(model.returnWarning != nil)
            // A still-standing warning stays dismissed across looks.
            model.dismissReturnWarning()
            await model.refreshWatch()
            #expect(model.returnWarning == nil)
        }

        // MARK: Notices (N3)

        @Test func `the notice row takes no room unless a notice shows`() {
            let shell = shell()
            #expect(!MacMigrationNotices(model: shell).showsAny)
            shell.preferences.migration.suggestionPending = true
            #expect(MacMigrationNotices(model: shell).showsAny)
            shell.preferences.migration.suggestionPending = false
            shell.preferences.migration.killSwitchNotApplied = true
            #expect(MacMigrationNotices(model: shell).showsAny)
            shell.dismissKillSwitchNotApplied()
            #expect(!MacMigrationNotices(model: shell).showsAny)
        }
    }
#endif
