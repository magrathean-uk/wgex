// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// The "WireGuard is on again" watcher, and what a migration leaves in preferences and source.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacMigrationWatchTests {
        // MARK: Watching for WireGuard coming back

        @Test func `a warning needs a wanted WGEX tunnel and an official tunnel or On-Demand that is on`() async {
            let model = MacMigrationModel()
            var wanted = false
            model.tunnelWanted = { wanted }
            model.scan = { MigrationTestScan.scan(.tunnelActive, active: ["home"]) }
            #expect(model.returnWarning == nil)
            await model.refreshWatch()
            #expect(model.returnWarning == nil) // no WGEX tunnel wanted
            wanted = true
            let warning = model.returnWarning
            #expect(warning?
                .message ==
                "WireGuard turned a tunnel on again (home). Turn it off, and turn off On-Demand, or WGEX may lose its connection.")
            model.scan = { MigrationTestScan.scan(.onDemandArmed, armed: ["home", "office"]) }
            await model.refreshWatch()
            #expect(model.returnWarning?.message.hasPrefix("On-Demand is on again in WireGuard for home and office.") == true)
            model.scan = { MigrationTestScan.scan(.unverified) }
            await model.refreshWatch()
            #expect(model.returnWarning == nil)
            model.scan = { .unavailable }
            await model.refreshWatch()
            #expect(model.returnWarning == nil)
        }

        @Test func `dismissing hides that warning and a different one shows again`() async {
            let model = MacMigrationModel()
            model.tunnelWanted = { true }
            model.scan = { MigrationTestScan.scan(.tunnelActive, active: ["home"]) }
            await model.refreshWatch()
            model.dismissReturnWarning()
            #expect(model.returnWarning == nil)
            await model.refreshWatch()
            #expect(model.returnWarning == nil)
            model.scan = { MigrationTestScan.scan(.tunnelActive, active: ["office"]) }
            await model.refreshWatch()
            #expect(model.returnWarning != nil)
        }

        @Test func `the watcher looks on app start and when the menu opens, once each and never by itself`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let app = MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
            let shell = app.shell
            var looks = 0
            shell.migration.scan = { looks += 1; return .unavailable }
            app.startMigrationWatching()
            app.startMigrationWatching()
            defer { app.stopObserving() }
            for _ in 0 ..< 500 where looks == 0 {
                try await Task.sleep(for: .milliseconds(10))
            }
            for _ in 0 ..< 50 {
                await Task.yield()
            }
            #expect(looks == 1)
            await shell.menuOpened()
            #expect(looks == 2)
            await Task.yield()
            #expect(looks == 2)
            shell.showsOnboarding = true
            await shell.menuOpened() // setup has its own check
            #expect(looks == 2)
        }

        @Test func `the menu and the window show the warning only while a WGEX tunnel is wanted`() async throws {
            let profile = TunnelProfile(name: "Home")
            var status = TunnelStatus.idle
            status.phase = .active(Generation(rawValue: 1)); status.protection = .protected; status.activeProfileID = profile.id
            status.measuredAt = Date()
            let shell = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: [profile], status: status,
            )
            shell.migration.scan = { MigrationTestScan.scan(.tunnelActive, active: ["home-split"]) }
            #expect(!MacMenuPresentation(model: shell).rows.contains { $0.id == "migrationWarning" })
            await shell.menuOpened()
            let row = try #require(MacMenuPresentation(model: shell).rows.first { $0.id == "migrationWarning" })
            #expect(row.title == "WireGuard is on again")
            #expect(row.command == nil && !row.enabled)
            // After the tunnel rows, so a look that finishes while the menu is open moves nothing under the cursor.
            let ids = MacMenuPresentation(model: shell).rows.map(\.id)
            let warningAt = try #require(ids.firstIndex(of: "migrationWarning"))
            #expect(try warningAt > #require(ids.firstIndex(of: profile.id.uuidString)))
            #expect(try warningAt < #require(ids.firstIndex(of: "manage")))
            #expect(row.help?.contains("home-split") == true)
            #expect(shell.wgexTunnelWanted)
            shell.receive(.idle, at: Date())
            #expect(!shell.wgexTunnelWanted)
            #expect(shell.migration.returnWarning == nil)
            #expect(!MacMenuPresentation(model: shell).rows.contains { $0.id == "migrationWarning" })
        }

        // MARK: Preferences

        @Test func `the migration record round trips and an old preferences file decodes to the default`() throws {
            var preferences = MacPreferences()
            preferences.migration.setupStep = "killSwitch"
            preferences.migration.setupImportedIDs = [UUID()]
            preferences.migration.setupImportedNames = ["home"]
            preferences.migration.setupKillSwitchChoice = true
            preferences.migration.firstConnectIDs = [UUID()]
            preferences.migration.killSwitchPending = [UUID()]
            preferences.migration.killSwitchNotApplied = true
            preferences.migration.setupOnDemandNames = ["home"]
            preferences.migration.onDemandReminder = ["office"]
            let decoded = try JSONDecoder().decode(MacPreferences.self, from: JSONEncoder().encode(preferences))
            #expect(decoded == preferences)
            let old = try JSONDecoder().decode(MacPreferences.self, from: Data(#"{"onboardingComplete":true}"#.utf8))
            #expect(old.migration == MacMigrationRecord())
            #expect(old.onboardingComplete)
        }

        // MARK: Source contracts

        @Test func `the migration views use only native controls and no literal copy`() throws {
            let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            for path in [
                "Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacOnboardingView+Migration.swift",
                "Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/Migration/MacMigrationNotices.swift",
            ] {
                let source = try String(contentsOf: root.appending(path: path), encoding: .utf8)
                for custom in ["macPrimary", "macSecondary", "ButtonStyle(", "Color.", "Image(systemName"] {
                    #expect(!source.contains(custom), "\(custom) in \(path)")
                }
            }
            let runner = try String(contentsOf: root.appending(path: "Apps/WGEXMac/MacScutilRunner.swift"), encoding: .utf8)
            #expect(runner.contains("/usr/sbin/scutil"))
            #expect(!runner.contains("availableData"), "the throwing read: availableData raises an uncatchable exception on a read error")
            #expect(runner.contains("SIGKILL"))
            #expect(!runner.contains("/bin/sh") && !runner.contains("/bin/zsh") && !runner.contains("Process.run"))
        }
    }
#endif
