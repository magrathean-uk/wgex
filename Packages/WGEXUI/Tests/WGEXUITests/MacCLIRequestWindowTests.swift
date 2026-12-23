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
