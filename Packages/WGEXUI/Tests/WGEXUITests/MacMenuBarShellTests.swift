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
        @MainActor private final class Looks {
            var count = 0
        }

        private func shell(
            _ service: FakeServiceController, profiles: [TunnelProfile] = [], hostGuarded: Bool = false,
        ) -> MacShellModel {
            MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: service, simulated: true, hostGuarded: hostGuarded),
                profiles: profiles,
            )
        }

        // MARK: Service not approved, not installed or not secured

        /// Only a missing approval is solved in System Settings; nothing there registers a service, so that button opens the
        /// page that does.
        @Test(arguments: [ServiceState.requiresApproval, .notRegistered, .notFound])
        func `a service that is not approved or installed is one line and one button that solves it in the menu and the window`(
            _ state: ServiceState,
        ) throws {
            let approval = state == .requiresApproval
            let service = FakeServiceController(initial: state)
            let model = shell(service)
            model.receiveService(state)
            // No tunnel exists or is selected: the notice and the button do not depend on one.
            #expect(model.profiles.isEmpty && model.selectedProfileID == nil)
            let notice = try #require(model.serviceNotice)
            #expect(notice.line == (approval ? MacStrings.serviceNotApproved : MacStrings.serviceNotInstalled))
            #expect(notice.button == (approval ? MacStrings.openLoginItemsSettings : MacStrings.openBackgroundService))
            #expect(notice.action == (approval ? .openApproval : .openServicePage))

            let rows = MacMenuPresentation(model: model).rows
            let reasons = rows.filter { $0.id == "reason" }
            #expect(reasons.map(\.title) == [notice.line])
            let button = try #require(rows.first { $0.id == "stateAction" })
            #expect(button.title == notice.button)
            #expect(button.command == (approval ? .openLoginItems : .openServicePage))
            #expect(button.enabled)
            #expect(rows.filter { $0.command == .openLoginItems || $0.command == .openServicePage }.count == 1)

            model.openApproval()
            #expect(service.calls == [.openApproval])
        }

        /// No tunnel can connect until the app is secured, so the window and the menu say so and lead to the page that does it.
        @Test func `a running service in an app that is not secured is a notice above the state rows`() throws {
            let model = shell(FakeServiceController(initial: .enabled))
            model.receiveService(.enabled)
            model.secureInstall = .needsAttention(.bundleWritable)
            let notice = try #require(model.serviceNotice)
            #expect(notice.line == MacStrings.secureInstallNeededSecureThe && notice.action == .openServicePage)
            let rows = MacMenuPresentation(model: model).rows
            #expect(rows.first { $0.id == "updateReason" }?.title == notice.line)
            #expect(rows.first { $0.id == "updateAction" }?.command == .openServicePage)
            // An older service is updated first.
            model.offerUpdate(true)
            #expect(model.serviceNotice?.action == .updateService)
            for state in [SecureInstallState.verified, .checking, .notReporting] {
                #expect(MacServiceNotice(state: .enabled, hostGuarded: false, install: state) == nil)
            }
        }

        /// Unknown has one cause in both places. The tunnel page's row leads to the Background Service page, which resolves it.
        @Test func `the page and the menu name the same cause when nothing can be activated`() {
            let model = shell(FakeServiceController(initial: .enabled), profiles: [TunnelProfile(name: "Home")])
            model.receiveService(.enabled)
            func page() -> MacTunnelPagePresentation.Status {
                MacTunnelPagePresentation(model: model, profile: model.profiles[0]).status
            }
            func reason() -> String? {
                MacMenuPresentation(model: model).rows.first { $0.id == "reason" }?.title
            }
            let now = Date(timeIntervalSince1970: 1_800_000_000)
            var answering = TunnelStatus(phase: .idle, protection: .unknown, transport: nil, health: .idle, recentEvents: [])
            answering.serviceResponding = true
            answering.measuredAt = now
            model.receive(answering, at: now)
            #expect(page().extra == .serviceUnverified)
            #expect(reason() == PhaseStrings.serviceAnswersUnverified)
            // The app is not where, or not installed as, it must be: the notice above the page has the line and the button.
            for issue in [SecureInstallIssue.notInApplications, .bundleWritable, .serviceNotVerified, .serviceOutdated] {
                model.secureInstall = .needsAttention(issue)
                #expect(page().extra == nil)
                #expect(model.serviceNotice?.action == .openServicePage)
                #expect(!page().buttonEnabled)
                #expect(reason() == MacStrings.secureInstallNeedsAttention)
            }
            model.secureInstall = .verified
            // The service refused this app for its version.
            model.receiveConnection(.disconnected(lastError: "appTooOld"))
            #expect(page().extra == .serviceNeedsAttention(MacStrings.appTooOldConsequence + " " + MacStrings.appTooOldAction))
            #expect(reason() == MacStrings.appTooOldTitle)
            model.receiveConnection(.connected(daemonBuild: 10))
            model.receiveConnection(.disconnected(lastError: nil))
            #expect(page().extra == .serviceNotAnswering)
            #expect(reason() == MacStrings.menuServiceUnavailable)
            // Not approved: the notice above the page has the line and the button, so the page does not add a second row.
            model.receiveService(.requiresApproval)
            #expect(page().extra == nil)
            #expect(reason() == MacStrings.serviceNotApproved)
        }

        @Test func `an enabled service, or the host guard, shows no notice`() {
            let enabled = shell(FakeServiceController(initial: .enabled))
            enabled.receiveService(.enabled)
            #expect(enabled.serviceNotice == nil)
            #expect(!MacMenuPresentation(model: enabled).rows.contains { $0.command == .openLoginItems })
            let guarded = shell(FakeServiceController(initial: .notRegistered), hostGuarded: true)
            #expect(guarded.serviceNotice == nil)
        }

        @Test func `approval in System Settings is noticed without a relaunch or the app coming forward`() async throws {
            let service = FakeServiceController(initial: .requiresApproval)
            let model = MacShellModel(dependencies: .init(
                backend: FakeTunnelBackend(), service: service, simulated: true, operations: .init(refreshDaemon: { true }),
            ))
            model.receiveService(.requiresApproval)
            #expect(model.serviceNotice != nil)
            let looks = Looks()
            let watch = Task {
                await model.watchServiceApproval(every: .milliseconds(1)) { _ in
                    looks.count += 1
                    // The user switches WGEX on in System Settings after the first look.
                    service.transition(to: .enabled)
                }
            }
            /// A bounded wait that also ends on cancellation; a watch that never gets there is stopped and joined.
            func requireDaemonRunning(_ step: Comment) async throws {
                for _ in 0 ..< 5000 where !model.daemonRunning && !Task.isCancelled {
                    try? await Task.sleep(for: .milliseconds(1))
                }
                if !model.daemonRunning {
                    watch.cancel()
                    await watch.value
                }
                try #require(model.daemonRunning, step)
            }
            try await requireDaemonRunning("the watch did not notice the first approval")
            #expect(looks.count == 1)
            #expect(model.serviceNotice == nil)
            #expect(model.daemonRunning)
            #expect(!MacMenuPresentation(model: model).rows.contains { $0.command == .openLoginItems })
            // An enabled service is not read again: the watch sleeps until the state changes, and then looks again.
            for _ in 0 ..< 100 {
                await Task.yield()
            }
            #expect(looks.count == 1)
            service.transition(to: .requiresApproval)
            model.receiveService(.requiresApproval)
            try await requireDaemonRunning("the watch did not notice the second approval")
            #expect(looks.count == 2)
            watch.cancel()
            await watch.value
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

        @Test func `Quit goes ahead under a sheet, waits for a save and asks before it drops an edit`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let app = MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
            var ended: [Bool] = []
            // Setup is a sheet on the window; it no longer holds the app.
            app.shell.showsOnboarding = true
            var quits = app.quit { ended.append($0) }
            #expect(quits && ended == [false])
            app.shell.showsOnboarding = false
            // An untouched editor has nothing to lose.
            app.openNewProfile()
            quits = app.quit { ended.append($0) }
            #expect(quits && ended == [false, false])
            // One with an edit, or with text the form does not have yet, asks in its own sheet instead.
            let editor = try #require(app.editor)
            editor.hasUnsavedText = true
            quits = app.quit { ended.append($0) }
            #expect(!quits)
            #expect(editor.showsDiscardConfirmation && editor.quitsAfterDiscard)
            editor.showsDiscardConfirmation = false
            editor.quitsAfterDiscard = false
            editor.hasUnsavedText = false
            editor.draft.name = "Typed but not saved"
            quits = app.quit { ended.append($0) }
            #expect(!quits && editor.showsDiscardConfirmation)
            #expect(ended.count == 2 && app.editor === editor)
            editor.quitsAfterDiscard = false
            app.closeEditor()
            // A save that is writing is told apart, so that it can finish.
            app.importSaving = true
            quits = app.quit { ended.append($0) }
            #expect(quits && ended == [false, false, true])
        }

        @Test func `both Quit commands go through the one path that ends sheets`() throws {
            let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            for file in ["WGEXMacApp.swift", "MacStatusItemController.swift"] {
                let source = try String(contentsOf: root.appending(path: "Apps/WGEXMac/\(file)"), encoding: .utf8)
                #expect(source.contains("model.quit()"), "\(file)")
                #expect(!source.contains("terminate(nil)"), "\(file)")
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
