// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXDaemonClient
    import WGEXUI

    /// Requests that reach a WGEX without a window: they are served from launch, an export brings the window up first, and a
    /// request folder that was replaced is watched again.
    @MainActor
    @Suite("CLI requests without a window", .timeLimit(.minutes(2)))
    private struct MacCLIRequestWindowTests {
        private struct Setup {
            let rig: MacRig
            let server: MacCLIRequestServer
            let spool: CLIAppSpool
        }

        private func setUp() async throws -> Setup {
            let rig = try MacRig()
            try rig.importFiles([("Home.conf", RoundTripKit.config(seed: 1))])
            await rig.addAll()
            rig.app.importing = false
            let spool = CLIAppSpool(directory: rig.root.appendingPathComponent("spool"))
            let server = MacCLIRequestServer(model: rig.app, spool: spool)
            server.confirm = { _, _ in .approved }
            server.present = {}
            server.pollInterval = .milliseconds(10)
            server.windowWait = .milliseconds(200)
            return Setup(rig: rig, server: server, spool: spool)
        }

        private func tearDown(_ setup: Setup) {
            setup.server.stop()
            try? FileManager.default.removeItem(at: setup.rig.root)
        }

        private func killSwitch(_ setup: Setup, _ enabled: Bool) async throws -> CLIAppResponse.Status {
            let id = try #require(setup.rig.app.shell.profiles.first?.id)
            let request = CLIAppRequest(action: .setKillSwitch, profileID: id, enabled: enabled)
            return try await setup.spool.submit(request, wait: 20, poll: .milliseconds(5)).status
        }

        @Test func `a started server answers without a window`() async throws {
            let setup = try await setUp()
            defer { tearDown(setup) }
            setup.server.start()
            #expect(try await killSwitch(setup, true) == .done)
            #expect(setup.rig.app.shell.profiles.first?.protection.killSwitch == true)
            #expect(!setup.rig.app.mainWindowVisible)
        }

        @Test func `the launch pass starts the server, not the window`() throws {
            let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            let app = try String(contentsOf: root.appending(path: "Apps/WGEXMac/WGEXMacApp.swift"), encoding: .utf8)
            let parts = app.components(separatedBy: "model.startCLIRequests()")
            try #require(parts.count == 2)
            #expect(parts[0].contains("activation: { loginLaunch in"))
            #expect(!parts[0].contains("public var body: some Scene"))
        }

        @Test func `a request folder that is removed or replaced is watched again`() async throws {
            let setup = try await setUp()
            defer { tearDown(setup) }
            setup.server.start()
            #expect(try await killSwitch(setup, true) == .done)
            try FileManager.default.removeItem(at: setup.spool.directory)
            #expect(try await killSwitch(setup, false) == .done)
            try FileManager.default.moveItem(
                at: setup.spool.directory, to: setup.rig.root.appendingPathComponent("old-spool"),
            )
            #expect(try await killSwitch(setup, true) == .done)
        }

        @Test func `a folder that was unsafe at the start is served once it is repaired and the app starts again`() async throws {
            let setup = try await setUp()
            defer { tearDown(setup) }
            let path = setup.spool.directory.path
            try FileManager.default.createDirectory(at: setup.spool.directory, withIntermediateDirectories: true)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: path)
            setup.server.start()
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: path)
            setup.server.start()
            #expect(try await killSwitch(setup, true) == .done)
        }

        // MARK: Removed app data

        private final class Removal {
            var underWay = false
        }

        /// The folder in a container of its own, as in the app, so that a removal can delete the whole container.
        private func setUpInContainer() async throws -> (setup: Setup, container: URL, removal: Removal) {
            let base = try await setUp()
            let container = base.rig.root.appendingPathComponent("container")
            let spool = CLIAppSpool(directory: container.appendingPathComponent("cli-requests"))
            let server = MacCLIRequestServer(model: base.rig.app, spool: spool)
            server.confirm = base.server.confirm
            let removal = Removal()
            server.allowed = { !removal.underWay }
            return (Setup(rig: base.rig, server: server, spool: spool), container, removal)
        }

        private func until(_ condition: () -> Bool) async throws {
            for _ in 0 ..< 1000 where !condition() {
                try await Task.sleep(for: .milliseconds(5))
            }
            #expect(condition())
        }

        @Test func `removed app data stays away while the app is still open, until WGEX is set up again`() async throws {
            let (setup, container, removal) = try await setUpInContainer()
            defer { tearDown(setup) }
            setup.server.start()
            #expect(try await killSwitch(setup, true) == .done)

            removal.underWay = true
            try FileManager.default.removeItem(at: container)
            // The watcher has seen the removal once it lets go of the folder.
            try await until { !setup.server.isWatching }
            // The finished screen is still up and the person comes back to the app.
            setup.server.start()
            setup.server.wake()
            await setup.server.drain()
            try await Task.sleep(for: .milliseconds(50))
            #expect(!FileManager.default.fileExists(atPath: container.path))
            #expect(!setup.server.isWatching)

            removal.underWay = false
            setup.server.resume()
            #expect(setup.server.isWatching)
            #expect(try await killSwitch(setup, false) == .done)
        }

        @Test func `a removal that stops half-way serves nothing, and what waits is served after a new setup`() async throws {
            let (setup, _, removal) = try await setUpInContainer()
            defer { tearDown(setup) }
            setup.server.start()
            removal.underWay = true
            let id = try #require(setup.rig.app.shell.profiles.first?.id)
            let request = CLIAppRequest(action: .setKillSwitch, profileID: id, enabled: true)
            let waiting = Task { try await setup.spool.submit(request, wait: 20, poll: .milliseconds(5)) }
            let file = setup.spool.directory.appendingPathComponent("\(request.id.uuidString).request")
            try await until { FileManager.default.fileExists(atPath: file.path) }
            await setup.server.drain()
            try await Task.sleep(for: .milliseconds(50))
            #expect(FileManager.default.fileExists(atPath: file.path))
            #expect(setup.rig.app.shell.profiles.first?.protection.killSwitch == false)
            // The folder is still there and still watched, so only the resume makes the server look again.
            removal.underWay = false
            setup.server.resume()
            #expect(try await waiting.value.status == .done)
        }

        @Test func `a yes given after the removal began changes nothing`() async throws {
            let (setup, _, removal) = try await setUpInContainer()
            defer { tearDown(setup) }
            setup.server.start()
            #expect(try await killSwitch(setup, true) == .done)
            setup.server.confirm = { _, _ in
                removal.underWay = true
                return .approved
            }
            #expect(try await killSwitch(setup, false) == .failed)
            #expect(setup.rig.app.shell.profiles.first?.protection.killSwitch == true)
        }

        // MARK: Export

        private func export(_ setup: Setup, all: Bool) async throws -> CLIAppResponse.Status {
            let id = try #require(setup.rig.app.shell.profiles.first?.id)
            return await setup.server.handle(
                all ? CLIAppRequest(action: .openExportAll) : CLIAppRequest(action: .openExport, profileID: id),
            )
        }

        @Test(arguments: [false, true])
        func `an export opens the closed main window before it says opened`(all: Bool) async throws {
            let setup = try await setUp()
            defer { tearDown(setup) }
            let app = setup.rig.app
            var opens = 0
            app.installWindowOpener { [weak app] in
                opens += 1
                #expect(app?.exportModel == nil && app?.exportAllConfirming == false)
                app?.mainWindowVisibility(true)
            }
            #expect(try await export(setup, all: all) == .opened)
            #expect(opens == 1)
            #expect(all ? app.exportAllConfirming : app.exportModel != nil)
        }

        @Test(arguments: [false, true])
        func `an export whose window never shows fails and does not block the next one`(all: Bool) async throws {
            let setup = try await setUp()
            defer { tearDown(setup) }
            let app = setup.rig.app
            app.installWindowOpener {}
            #expect(try await export(setup, all: all) == .failed)
            #expect(app.exportModel == nil && !app.exportAllConfirming)
            app.installWindowOpener { [weak app] in app?.mainWindowVisibility(true) }
            #expect(try await export(setup, all: all) == .opened)
        }
    }
#endif
