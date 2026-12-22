// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// The menu bar app's shell: the service notice in the menu and the window, Help, Quit and the update command.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacMenuBarShellTests {
        private func shell(
            _ service: FakeServiceController, profiles: [TunnelProfile] = [], hostGuarded: Bool = false,
        ) -> MacShellModel {
            MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: service, simulated: true, hostGuarded: hostGuarded),
                profiles: profiles,
            )
        }

        // MARK: Service not approved or not installed

        @Test(arguments: [ServiceState.requiresApproval, .notRegistered, .notFound])
        func `a service that is not approved or installed is one line and one Login Items button in the menu and the window`(
            _ state: ServiceState,
        ) throws {
            let service = FakeServiceController(initial: state)
            let model = shell(service)
            model.receiveService(state)
            // No tunnel exists or is selected: the notice and the button do not depend on one.
            #expect(model.profiles.isEmpty && model.selectedProfileID == nil)
            let notice = try #require(model.serviceNotice)
            #expect(notice.line == (state == .requiresApproval ? MacStrings.serviceNotApproved : MacStrings.serviceNotInstalled))
            #expect(notice.button == MacStrings.openLoginItemsSettings)

            let rows = MacMenuPresentation(model: model).rows
            let reasons = rows.filter { $0.id == "reason" }
            #expect(reasons.map(\.title) == [notice.line])
            let button = try #require(rows.first { $0.id == "stateAction" })
            #expect(button.title == notice.button)
            #expect(button.command == .openLoginItems)
            #expect(button.enabled)
            #expect(rows.filter { $0.command == .openLoginItems }.count == 1)

            model.openApproval()
            #expect(service.calls == [.openApproval])
        }

        @Test func `an enabled service, or the host guard, shows no notice`() {
            let enabled = shell(FakeServiceController(initial: .enabled))
            enabled.receiveService(.enabled)
            #expect(enabled.serviceNotice == nil)
            #expect(!MacMenuPresentation(model: enabled).rows.contains { $0.command == .openLoginItems })
            let guarded = shell(FakeServiceController(initial: .notRegistered), hostGuarded: true)
            #expect(guarded.serviceNotice == nil)
        }

        @Test func `approval in System Settings is noticed without a relaunch or the app coming forward`() async {
            let service = FakeServiceController(initial: .requiresApproval)
            let model = MacShellModel(dependencies: .init(
                backend: FakeTunnelBackend(), service: service, simulated: true, operations: .init(refreshDaemon: { true }),
            ))
            model.receiveService(.requiresApproval)
            #expect(model.serviceNotice != nil)
            var sleeps = 0
            await model.watchServiceApproval(every: .milliseconds(1)) { _ in
                sleeps += 1
                // The user switches WGEX on in System Settings after the first look; the second look ends the test.
                if sleeps == 1 { service.transition(to: .enabled) }
                if sleeps == 3 { throw CancellationError() }
            }
            #expect(model.serviceState == .enabled)
            #expect(model.serviceNotice == nil)
            #expect(model.daemonRunning)
            #expect(!MacMenuPresentation(model: model).rows.contains { $0.command == .openLoginItems })
        }

        // MARK: Help, updates and Quit

        @Test func `Help lists Report a Problem and Export Diagnostics, and the issues page is the project's GitHub`() throws {
            let rows = MacMenuPresentation(model: shell(FakeServiceController(initial: .enabled))).rows
            let report = try #require(rows.first { $0.command == .reportProblem })
            let export = try #require(rows.first { $0.command == .exportDiagnostics })
            #expect(report.title == "Report a Problem…")
            #expect(export.title == "Export Diagnostics…")
            #expect(report.enabled && export.enabled)
            let url = try #require(MacHelp.issuesURL)
            #expect(url.absoluteString == "https://github.com/magrathean-uk/wgex/issues")
        }

        @Test func `Export Diagnostics asks the window for the Log page and its export sheet`() {
            let model = shell(FakeServiceController(initial: .enabled))
            #expect(!model.presentsDiagnosticsExport)
            model.showDiagnosticsExport()
            #expect(model.presentsDiagnosticsExport)
            #expect(model.windowSelection == .settings(.diagnostics))
        }

        @Test func `Check for Updates is in the menu only for a build with an update feed`() throws {
            let model = shell(FakeServiceController(initial: .enabled))
            #expect(model.updateCommand == nil)
            #expect(!MacMenuPresentation(model: model).rows.contains { $0.command == .checkForUpdates })
            model.updateCommandProvider = { MacUpdateCommand(title: MacStrings.checkForUpdates, enabled: false) }
            let row = try #require(MacMenuPresentation(model: model).rows.first { $0.command == .checkForUpdates })
            #expect(row.title == "Check for Updates…")
            #expect(!row.enabled)
            model.updateCommandProvider = { MacUpdateCommand(title: MacStrings.installUpdateAndRestartEllipsis, enabled: true) }
            let install = try #require(MacMenuPresentation(model: model).rows.first { $0.command == .checkForUpdates })
            #expect(install.title == MacStrings.installUpdateAndRestartEllipsis && install.enabled)
        }

        /// The menu controller reuses an item per row identity; a repeated identity breaks its in-place update (AppKit throws).
        @Test(arguments: [ServiceState.enabled, .requiresApproval, .notRegistered])
        func `every menu row has its own identity, with and without an update command`(_ state: ServiceState) {
            let model = shell(FakeServiceController(initial: state), profiles: [TunnelProfile(name: "Home")])
            model.receiveService(state)
            for withFeed in [false, true] {
                if withFeed {
                    model.updateCommandProvider = { MacUpdateCommand(title: MacStrings.checkForUpdates, enabled: true) }
                } else {
                    model.updateCommandProvider = nil
                }
                let ids = MacMenuPresentation(model: model).rows.map(\.id)
                #expect(Set(ids).count == ids.count)
            }
        }

        @Test func `Quit says the tunnel stays up while one is running`() throws {
            let idle = shell(FakeServiceController(initial: .enabled))
            let quitIdle = try #require(MacMenuPresentation(model: idle).rows.first { $0.command == .quit })
            #expect(quitIdle.title == MacStrings.quitWGEX)
            #expect(quitIdle.help == MacStrings.quittingDoesNotDisconnectTheTunnel)
            let profile = TunnelProfile(name: "Home")
            var status = TunnelStatus.idle
            status.activeProfileID = profile.id
            let running = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(initial: .enabled), simulated: true),
                profiles: [profile], status: status,
            )
            let quit = try #require(MacMenuPresentation(model: running).rows.first { $0.command == .quit })
            #expect(quit.title == "Quit WGEX (Tunnel Stays Up)")
        }
    }
#endif
