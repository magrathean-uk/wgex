// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    @testable import WGEXUI

    /// The app side of the guided migration: setup's hand-over to the import session, the Trash offer, the kill-switch
    /// save, and the `scutil` runner's limits (harmless system programs stand in for `scutil`).
    @MainActor @Suite(.timeLimit(.minutes(3)))
    private struct MacMigrationAppTests {
        private static let fixture = EditorFixtures.root.appendingPathComponent("conf/ipv6-dual-stack.conf")

        private func app(_ root: URL) -> MacAppModel {
            MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
        }

        private func conf(_ name: String, in root: URL) throws -> URL {
            let directory = root.appendingPathComponent("files", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let url = directory.appendingPathComponent(name)
            try Data(contentsOf: Self.fixture).write(to: url)
            return url
        }

        @Test func `dropped files leave setup, go through the import session and setup comes back with the count`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            var trashed: [URL] = []
            model.trashItem = { trashed.append($0) }
            let file = try conf("home.conf", in: root)
            model.requestWindow(.setup) {}
            model.shell.revisit(.bringTunnels)
            #expect(model.importMigrationFiles([file]))
            // The setup sheet closes first; the import never opens on top of it.
            #expect(!model.shell.showsOnboarding && !model.importing)
            model.setupSheetDismissed()
            #expect(model.importing)
            await model.importSession.task?.value
            #expect(model.importReviews.count == 1)
            await model.confirmAllImports()?.value
            #expect(model.shell.migration.importedCount == 1)
            #expect(model.shell.migration.importedNames == model.shell.profiles.map(\.name))
            // The existing Trash offer applies, and nothing moves until the user chooses.
            #expect(model.importSession.trashOffers.map(\.name) == ["home.conf"])
            #expect(trashed.isEmpty)
            #expect(!model.shell.showsOnboarding)
            model.moveImportSourcesToTrash()
            #expect(trashed == [file])
            #expect(!model.importing)
            model.importSheetDismissed()
            #expect(model.shell.showsOnboarding)
            #expect(model.shell.onboardingStep == .bringTunnels)
            #expect(model.shell.canAdvance)
            #expect(!model.setupResumesAfterImport)
        }

        @Test func `an unreadable file is accounted for and setup comes back with nothing imported`() async {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            model.requestWindow(.setup) {}
            model.shell.revisit(.bringTunnels)
            #expect(model.importMigrationFiles([root.appendingPathComponent("missing.conf")]))
            model.setupSheetDismissed()
            await model.importSession.task?.value
            #expect(model.importSession.skipped.map(\.name) == ["missing.conf"])
            #expect(model.importing, "the sheet stays up and lists the file it could not read")
            model.cancelImport()
            model.importSheetDismissed()
            #expect(model.shell.showsOnboarding)
            #expect(model.shell.migration.importedCount == 0)
            #expect(!model.shell.canAdvance)
        }

        @Test func `files imported outside setup are not counted as migrated`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            try model.importURLs([conf("home.conf", in: root)])
            let saving = try #require(model.confirmAllImports())
            await saving.value
            // The count says nothing unless the file really was added.
            #expect(try await model.profileStore.list().map(\.name) == ["home"])
            #expect(model.importSession.addedNames == ["home"])
            #expect(model.shell.migration.importedCount == 0)
        }

        @Test func `setup does not return over an editor that Create Empty Tunnel is about to open`() {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            model.setupResumesAfterImport = true
            model.pendingEmptyTunnel = true
            model.resumeSetupAfterImport()
            #expect(!model.shell.showsOnboarding && !model.setupResumesAfterImport)
        }

        @Test func `applying the kill switch saves it on the one tunnel it is asked for`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            model.requestWindow(.setup) {}
            try model.importURLs([conf("home.conf", in: root)])
            await model.confirmAllImports()?.value
            #expect(model.shell.profiles.count == 1)
            let saved = try #require(model.shell.profiles.first)
            #expect(!saved.protection.killSwitch)
            let other = UUID()
            #expect(await model.applyKillSwitch(to: saved.id) == .saved)
            #expect(await model.applyKillSwitch(to: other) == .saved, "a tunnel deleted since has nothing left to save")
            #expect(model.shell.profiles.first { $0.id == saved.id }?.protection.killSwitch == true)
            let stored = try await model.profileStore.list()
            #expect(stored.first { $0.id == saved.id }?.protection.killSwitch == true)
        }

        // MARK: The scutil runner

        @Test func `the runner returns output, and refuses other programs' arguments`() async throws {
            let echo = MacScutilRunner(executable: URL(filePath: "/bin/echo"))
            #expect(try echo.execute(["hello"]) == "hello\n")
            await #expect(throws: MacScutilRunner.Failure.notAllowed) { try await echo.run(arguments: ["hello"]) }
        }

        @Test func `a run that takes too long is cut off`() {
            let sleeper = MacScutilRunner(executable: URL(filePath: "/bin/sleep"), timeout: 0.3)
            let started = Date()
            #expect(throws: MacScutilRunner.Failure.timedOut) { try sleeper.execute(["30"]) }
            #expect(Date().timeIntervalSince(started) < 10)
        }

        @Test func `a child that ignores SIGTERM is killed after the grace period`() {
            let stubborn = MacScutilRunner(executable: URL(filePath: "/bin/sh"), timeout: 0.3, killGrace: 0.3)
            let started = Date()
            #expect(throws: MacScutilRunner.Failure.timedOut) {
                try stubborn.execute(["-c", "trap '' TERM; while :; do :; done"])
            }
            #expect(Date().timeIntervalSince(started) < 10)
        }

        @Test func `output over the cap is cut off`() {
            let endless = MacScutilRunner(executable: URL(filePath: "/usr/bin/yes"), timeout: 10, maximumBytes: 4096)
            #expect(throws: MacScutilRunner.Failure.outputTooLarge) { try endless.execute([]) }
        }

        @Test func `a failing exit and a missing program are errors`() {
            #expect(throws: MacScutilRunner.Failure.exited(1)) {
                try MacScutilRunner(executable: URL(filePath: "/usr/bin/false")).execute([])
            }
            #expect(throws: MacScutilRunner.Failure.launchFailed) {
                try MacScutilRunner(executable: URL(filePath: "/nonexistent/scutil")).execute([])
            }
        }

        @Test func `the real runner is pinned to the system scutil`() {
            #expect(MacScutilRunner().executable.path == "/usr/sbin/scutil")
            #expect(MacScutilRunner().timeout == 5)
            #expect(MacScutilRunner().maximumBytes == ScutilNCParser.maximumInputBytes)
        }
    }
#endif
