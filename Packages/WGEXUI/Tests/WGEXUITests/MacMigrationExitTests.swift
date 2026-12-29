// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// The user can always leave the migration (Back, Continue Anyway, Stop Migration, Finish Later), and a resumed run never
    /// reuses an earlier look at WireGuard.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacMigrationExitTests {
        private func running(on step: MacOnboardingStep, imported: Int = 1) -> MacShellModel {
            let shell = MigrationTestScan.shell(path: (0 ..< imported).map { _ in UUID() })
            shell.showsOnboarding = true
            shell.moveSetup(to: step)
            return shell
        }

        private func scanning(_ shell: MacShellModel, _ result: MigrationScanResult) {
            shell.migration.scan = { result }
        }

        // MARK: Back and Continue Anyway

        @Test func `Back on the turn-off step returns to the import step and keeps the imports`() {
            let shell = running(on: .turnOffWireGuard)
            let ids = shell.migration.importedIDs
            shell.goBackFromTurnOff()
            #expect(shell.onboardingStep == .bringTunnels && shell.migration.importedIDs == ids)
            #expect(shell.preferences.migration.setupStep == "bringTunnels")
            shell.goBackFromTurnOff()
            #expect(shell.onboardingStep == .bringTunnels, "only the turn-off step has Back")
        }

        @Test func `Continue Anyway moves on only after the confirmation, which names the risk`() async {
            let shell = running(on: .turnOffWireGuard)
            scanning(shell, MigrationTestScan.scan(.tunnelActive, active: ["home"]))
            await shell.migration.checkWireGuard()
            #expect(!shell.canAdvance, "Continue stays off while a tunnel is on")
            shell.confirmContinueAnyway()
            #expect(shell.onboardingStep == .turnOffWireGuard, "no confirmation asked yet: nothing moves")
            shell.askToContinueAnyway()
            #expect(shell.migration.confirmingContinueAnyway && shell.onboardingStep == .turnOffWireGuard)
            #expect(MigrationCopy.continueAnywayWarning.contains("WireGuard may take traffic back"))
            shell.migration.confirmingContinueAnyway = false // Cancel
            shell.confirmContinueAnyway()
            #expect(shell.onboardingStep == .turnOffWireGuard)
            shell.askToContinueAnyway()
            shell.confirmContinueAnyway()
            #expect(shell.onboardingStep == .killSwitch && !shell.migration.confirmingContinueAnyway)
            #expect(shell.preferences.migration.setupStep == "killSwitch")
        }

        @Test func `Continue Anyway is not asked while a look is running or on another step`() async {
            let other = running(on: .bringTunnels)
            other.askToContinueAnyway()
            #expect(!other.migration.confirmingContinueAnyway)
            let looking = running(on: .turnOffWireGuard)
            looking.migration.scan = { [weak looking] in
                // Asked from inside the look, so that the step is right and only the running look stands in the way.
                if let looking {
                    #expect(looking.onboardingStep == .turnOffWireGuard && looking.migration.turnOffState == .checking)
                    looking.askToContinueAnyway()
                    #expect(!looking.migration.confirmingContinueAnyway)
                }
                return MigrationTestScan.scan(.tunnelActive, active: ["home"])
            }
            await looking.migration.checkWireGuard()
            looking.askToContinueAnyway()
            #expect(looking.migration.confirmingContinueAnyway, "the finished look permits the question")
        }

        // MARK: Stop Migration and Finish Later

        @Test func `Stop Migration ends the run, clears the record and leaves later imports ordinary`() {
            for step in [MacOnboardingStep.bringTunnels, .turnOffWireGuard, .killSwitch] {
                let shell = running(on: step)
                shell.setKillSwitchChoice(true)
                #expect(shell.migrationRunActive)
                shell.stopMigration()
                let record = shell.preferences.migration
                #expect(!shell.migrationRunActive && !shell.migrationSetupUnfinished, "\(step)")
                #expect(record.setupStep == nil && record.setupImportedIDs.isEmpty && record.setupImportedNames.isEmpty, "\(step)")
                #expect(!record.setupKillSwitchChoice && record.firstConnectIDs.isEmpty && record.killSwitchPending.isEmpty, "\(step)")
                #expect(!shell.showsOnboarding && !shell.resumeMigrationSetup(), "\(step): nothing to resume")
                #expect(!MacMigrationNotices(model: shell).showsFinishSetup, "\(step)")
            }
        }

        @Test func `Finish Later keeps an unfinished run resumable, and closes a run with nothing in it`() {
            let shell = running(on: .turnOffWireGuard)
            shell.finishSetupLater()
            #expect(!shell.showsOnboarding && shell.migrationRunActive && shell.migrationSetupUnfinished)
            #expect(shell.resumeMigrationSetup() && shell.showsOnboarding)
            let empty = running(on: .bringTunnels, imported: 0)
            #expect(empty.migrationRunActive)
            empty.finishSetupLater()
            #expect(!empty.showsOnboarding && !empty.migrationRunActive, "later imports are not held back by an empty run")
        }

        /// The first look is held until the test lets it go; every later one answers at once with what is on by then.
        @MainActor private final class HeldLook {
            private var looks = 0
            private var gate: CheckedContinuation<MigrationScanResult, Never>?

            var isHeld: Bool { gate != nil }

            func look() async -> MigrationScanResult {
                looks += 1
                guard looks == 1 else { return MigrationTestScan.scan(.tunnelActive, active: ["home"]) }
                return await withCheckedContinuation { gate = $0 }
            }

            func release() { gate?.resume(returning: MigrationTestScan.scan(.clear)); gate = nil }
        }

        @Test(arguments: [true, false], [true, false])
        func `a setup look that returns after setup was left does not erase a newer warning`(stopped: Bool, late: Bool) async {
            let shell = running(on: .turnOffWireGuard)
            shell.migration.tunnelWanted = { true }
            let held = HeldLook()
            shell.migration.scan = { await held.look() }
            let check = Task { await shell.migration.checkWireGuard() }
            while !held.isHeld { await Task.yield() }
            if stopped { shell.stopMigration() } else { shell.finishSetupLater() }
            if !late {
                held.release()
                await check.value
            }
            await shell.menuOpened()
            held.release()
            await check.value
            #expect(shell.migration.returnWarning?.names == ["home"])
            #expect(shell.migration.turnOffState == .notChecked)
            if !stopped {
                #expect(shell.resumeMigrationSetup())
                #expect(shell.migration.turnOffState == .notChecked && !shell.canAdvance, "a resume looks again")
            }
        }

        // MARK: A resume looks again (S7)

        @Test func `a resume on the turn-off step forgets the earlier look and scans again`() async {
            let shell = running(on: .turnOffWireGuard)
            var looks = 0
            shell.migration.scan = { looks += 1; return MigrationTestScan.scan(.clear) }
            await shell.enteredOnboardingStep(.turnOffWireGuard)
            #expect(shell.migration.turnOffState == .clear && shell.canAdvance && looks == 1)
            shell.finishSetupLater()
            #expect(shell.resumeMigrationSetup())
            #expect(shell.migration.turnOffState == .notChecked && !shell.canAdvance, "the earlier clear is not reused")
            await shell.enteredOnboardingStep(shell.onboardingStep)
            #expect(looks == 2 && shell.canAdvance)
        }

        @Test func `a confirmation given before is gone after a resume`() async {
            let shell = running(on: .turnOffWireGuard)
            scanning(shell, .unavailable)
            await shell.migration.checkWireGuard()
            shell.migration.confirmedOff = true
            #expect(shell.canAdvance)
            shell.finishSetupLater()
            _ = shell.resumeMigrationSetup()
            #expect(!shell.migration.confirmedOff && !shell.canAdvance)
        }

        @Test func `a resume saved on the protection step lands on the turn-off step and scans`() async {
            let shell = running(on: .killSwitch)
            var looks = 0
            shell.migration.scan = { looks += 1; return MigrationTestScan.scan(.clear) }
            shell.finishSetupLater()
            #expect(shell.resumeMigrationSetup() && shell.onboardingStep == .turnOffWireGuard)
            await shell.enteredOnboardingStep(shell.onboardingStep)
            #expect(looks == 1)
            await shell.advanceOnboarding()
            #expect(shell.onboardingStep == .killSwitch)
        }

        // MARK: The screens

        private func source(_ path: String) throws -> String {
            let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            return try String(contentsOf: root.appending(path: path), encoding: .utf8)
        }

        @Test func `every migration step shows Stop Migration and Finish Later, and Finish Later answers Esc`() throws {
            let view = try source("Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacOnboardingView+Migration.swift")
            #expect(view.components(separatedBy: "\n            leaveRow").count - 1 == 3, "one leave row per migration step")
            #expect(view.contains("model.stopMigration()"))
            #expect(view.contains("Button(MigrationCopy.finishLater) { model.finishSetupLater() }"))
            #expect(view.contains(".keyboardShortcut(.cancelAction)"))
            #expect(view.contains("Button(MigrationCopy.back) { model.goBackFromTurnOff() }"))
            #expect(view.contains("Button(MigrationCopy.continueAnyway) { model.askToContinueAnyway() }"))
            #expect(view.contains("confirmingContinueAnyway"))
            #expect(view.components(separatedBy: "\n            openWireGuardButton").count - 1 == 1, "on the turn-off step")
            #expect(
                view.contains("note(MigrationCopy.bringExportHint)\n                openWireGuardButton"),
                "and where the export is asked for",
            )
            for id in ["stopMigration", "finishLater", "turnOffBack", "continueAnyway", "openWireGuard"] {
                #expect(WGEXAccessibility.catalogue.contains { $0.id == "wgex.onboarding.\(id)" }, Comment(rawValue: id))
            }
            let onboarding = try source("Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacOnboardingView.swift")
            #expect(onboarding.contains("model.finishSetupLater()"), "the window's close button is Finish Later too")
        }

        /// Read from the source: nothing here presses the view's button.
        @Test func `the Open WireGuard button's source asks whether the app is installed and calls the opener`() throws {
            let view = try source("Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacOnboardingView+Migration.swift")
            #expect(view.contains(
                "var openWireGuardButton: some View {\n"
                    + "            if model.migration.wireGuardInstalled() {\n"
                    + "                Button(MigrationCopy.openWireGuard) { model.migration.openWireGuard() }\n",
            ))
        }

        @Test func `the banner and the menu row use the setup route, and the status item handles the row`() throws {
            let notices = try source("Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/Migration/MacMigrationNotices.swift")
            #expect(notices.contains("model.routeWindow(.setup)"))
            let status = try source("Apps/WGEXMac/MacStatusItemController.swift")
            #expect(status.contains("case .finishSetup:") && status.contains("requestWindow(.setup)"))
            let launch = try source("Apps/WGEXMac/MacAppModel.swift")
            #expect(!launch.contains("resumeMigrationSetup()"), "a launch never forces setup back")
        }
    }
#endif
