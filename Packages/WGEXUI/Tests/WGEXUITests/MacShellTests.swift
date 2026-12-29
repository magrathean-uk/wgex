// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import SwiftUI
    import Synchronization
    import Testing
    import WGEXCore
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    @MainActor
    @Suite("Mac shell - unhosted, fakes only")
    private struct MacShellTests {
        private nonisolated static let date = Date(timeIntervalSince1970: 1_800_000_000)
        private nonisolated static let generation = Generation(rawValue: 7)

        private func shell(
            _ backend: FakeTunnelBackend = FakeTunnelBackend(),
            service: FakeServiceController = FakeServiceController(),
            operations: MacShellOperations = MacShellOperations(),
        ) -> MacShellModel {
            MacShellModel(
                dependencies: MacShellDependencies(backend: backend, service: service, simulated: true, operations: operations),
                profiles: [(try? EditorFixtures.profile()) ?? TunnelProfile(name: "Fixture")],
                status: .idle,
                now: Self.date,
            )
        }

        private func status(_ verdict: ProtectionVerdict) -> TunnelStatus {
            var status = TunnelStatus.idle
            switch verdict {
            case .protected: status.phase = .active(Self.generation); status.protection = .protected
            case .connecting: status.phase = .preparing(Self.generation); status.protection = .blocked
            case .reasserting: status.phase = .reasserting(Self.generation, reason: .wake); status.protection = .blocked
            case .blocked: status.phase = .failed(.timedOut, blockedByPolicy: true, needsSecrets: false); status.protection = .blocked
            case .captiveWindow:
                let expires = Self.date.addingTimeInterval(300)
                status.phase = .captiveWindow(Self.generation, expires: expires); status.protection = .captiveWindow(expires: expires)
            case .unprotected, .stale: break
            case .unsupported: status.protection = .unsupported
            case .inactive: status.protection = .unprotected
            case .unknown: status.protection = .unknown
            }
            return status
        }

        @Test(arguments: ProtectionVerdict.allCases.filter { $0 != .inactive })
        func `menu derives every orb state`(_ verdict: ProtectionVerdict) {
            let model = shell()
            model.receive(status(verdict), at: Self.date)
            if verdict == .stale {
                model.tick(at: Self.date.addingTimeInterval(16))
            }
            #expect(model.presentation.verdict == verdict)
            #expect(model.presentation.glyph == verdict.glyph)
            if verdict == .unknown || verdict == .stale {
                #expect(!model.presentation.colour.isProtectionColour)
            }
        }

        @Test(arguments: [
            TunnelPhase.preparing(generation),
            .configuring(generation),
            .reasserting(generation, reason: .wake),
            .failed(.timedOut, blockedByPolicy: true, needsSecrets: false),
            .idle
        ])
        func `captive button visible whenever enforcement blocked`(_ phase: TunnelPhase) {
            let model = shell()
            model.receive(TunnelStatus(phase: phase, protection: .blocked, transport: nil, health: .idle, recentEvents: []), at: Self.date)
            #expect(model.showsCaptiveButton)
        }

        @Test(arguments: [ProtectionState.protected, .unprotected, .unknown, .unsupported, .captiveWindow(expires: date)])
        func `captive button hidden for other protection`(_ protection: ProtectionState) {
            let model = shell()
            model.receive(
                TunnelStatus(phase: .idle, protection: protection, transport: nil, health: .idle, recentEvents: []),
                at: Self.date,
            )
            #expect(!model.showsCaptiveButton)
        }

        /// A sign-in window is refused under Lockdown, so the app does not offer one and says why in one line.
        @Test(arguments: [false, true])
        func `no sign-in offer under Lockdown, only the reason`(globalSetting: Bool) {
            let model = shell()
            model.receiveService(.enabled)
            var status = TunnelStatus(phase: .idle, protection: .blocked, transport: nil, health: .idle, recentEvents: [])
            status.lockdownActive = globalSetting ? nil : true
            model.preferences.global.lockdown = globalSetting
            model.receive(status, at: Self.date)
            #expect(!model.showsCaptiveButton)
            #expect(model.signInHeldBackByLockdown)
            let rows = MacMenuPresentation(model: model).rows
            #expect(rows.first { $0.id == "reason" }?.title == "No sign-in window while Lockdown is on.")
            #expect(!rows.contains { $0.command == .signIn })
        }

        @Test
        func `the service's Lockdown refusal reads as the one sentence the command line prints`() {
            #expect(MacErrorCopy(.signInLockdown).message == SignInLockdownCopy.message)
            #expect(SignInLockdownCopy
                .message ==
                "Lockdown is on, so there is no sign-in window. Turn Lockdown off to sign in to this network, then turn it back on.")
        }

        /// After an update the service is older than the app: the menu offers the administrator-approved update first, and
        /// keeps the state rows (a blocked Mac still needs its sign-in offer). An unapproved service has its own notice instead.
        @Test
        func `an older service after an update is offered Update Service in the menu`() throws {
            let model = shell()
            model.receiveService(.enabled)
            model.receive(status(.blocked), at: Self.date)
            model.offerUpdate(true)
            let rows = MacMenuPresentation(model: model).rows
            let update = try #require(rows.first { $0.id == "updateAction" })
            #expect(update.title == "Update Service…" && update.command == .updateService && update.enabled)
            #expect(rows.first { $0.id == "stateAction" }?.command == .signIn)
            let order = rows.map(\.id)
            let reason = try #require(order.firstIndex(of: "updateReason"))
            let state = try #require(order.firstIndex(of: "stateAction"))
            #expect(reason < state, "\(order)")
            model.offerUpdate(false)
            #expect(!MacMenuPresentation(model: model).rows.contains { $0.command == .updateService })
            model.offerUpdate(true)
            model.receiveService(.requiresApproval)
            #expect(!MacMenuPresentation(model: model).rows.contains { $0.command == .updateService })
        }

        /// After an update the first page the window shows is the one with the update step, once.
        @Test
        func `the window opens on the Background Service page after an update, once`() {
            let model = shell()
            model.routeWindow(.manageTunnels)
            #expect(model.windowSelection != .settings(.service))
            model.offerUpdate(true)
            model.routeWindow(.manageTunnels)
            #expect(model.windowSelection == .settings(.service))
            model.routeWindow(.manageTunnels)
            #expect(model.windowSelection != .settings(.service))
            // A finished update that is followed by another one brings the page forward again.
            model.offerUpdate(false)
            model.offerUpdate(true)
            model.routeWindow(.reopen)
            #expect(model.windowSelection == .settings(.service))
        }

        @Test
        func `quitting and destroying observers never disconnects`() async throws {
            let backend = FakeTunnelBackend(clock: FakeClock())
            let model = shell(backend)
            let profile = try #require(model.selectedProfile)
            try await backend.install(profile)
            try await backend.start(profile.id, transport: nil)
            let observer = Task { await model.observeTunnel() }
            defer { observer.cancel() }
            for _ in 0 ..< 100_000 where model.activeProfileID == nil {
                await Task.yield()
            }
            try #require(model.activeProfileID == profile.id)
            var terminated = false
            model.quit { terminated = true }
            observer.cancel()
            await observer.value
            #expect(terminated)
            #expect(!backend.calls.contains(.stop(profile.id)))
            #expect(backend.currentStatus.protection == .protected)
        }

        @Test
        func `setup registers on step 2 and holds Continue until the service runs and the app is secured`() async {
            let service = FakeServiceController()
            let model = shell(service: service, operations: MacShellOperations(secureInstall: { .verified }, refreshDaemon: { true }))
            model.daemonHooks.secureInstallStatus = { .needsAttention(.bundleWritable) }
            await model.advanceOnboarding(); #expect(model.onboardingStep == .backgroundService)
            #expect(service.calls == [.register])
            #expect(model.serviceState == .requiresApproval)
            #expect(model.operationMessage == nil)
            #expect(!model.canAdvance)
            await model.advanceOnboarding(); #expect(model.onboardingStep == .backgroundService)
            #expect(service.calls == [.register])
            model.openApproval(); #expect(service.calls.last == .openApproval)
            service.transition(to: .enabled)
            model.receiveService(.enabled)
            #expect(!model.daemonRunning)
            #expect(!model.canAdvance)
            await model.refreshService()
            #expect(model.daemonRunning)
            #expect(!model.canAdvance)
            await model.verifySecureInstall()
            #expect(model.canAdvance)
            await model.advanceOnboarding()
            #expect(model.onboardingStep == .bringTunnels)
            #expect(model.preferences.onboardingComplete)
            #expect(!model.canAdvance)
            await model.advanceOnboarding(); #expect(model.onboardingStep == .bringTunnels)
            #expect(service.calls == [.register, .openApproval])
            for step in MacOnboardingStep.allCases {
                model.revisit(step); #expect(model.onboardingStep == step)
            }
            model.receiveService(.notRegistered)
            #expect(!model.daemonRunning)
            #expect(model.secureInstall != .verified)
        }

        @Test(arguments: [ServiceState.requiresApproval, .notRegistered])
        func `registration error is shown only when registration really failed`(_ resultingState: ServiceState) async {
            let state = Mutex<ServiceState>(.notRegistered)
            let opened = Mutex(false)
            let service = ServiceController(
                operations: .init(
                    register: { state.withLock { $0 = resultingState }; throw ServiceError.system(code: 42) },
                    unregister: {}, status: { state.withLock { $0 } },
                    openApproval: { opened.withLock { $0 = true } }, plistExists: { true },
                ),
                isDebugBuild: false,
            )
            let model = MacShellModel(
                dependencies: MacShellDependencies(backend: FakeTunnelBackend(), service: service, simulated: true),
            )
            model.revisit(.backgroundService)
            await model.registerService()
            #expect(model.serviceState == resultingState)
            #expect(opened.withLock { $0 } == (resultingState == .requiresApproval))
            if resultingState == .requiresApproval {
                #expect(model.operationMessage == nil)
                #expect(!model.canAdvance)
            } else {
                #expect(model.operationMessage == MacErrorCopy(service: .system(code: 42)).message)
            }
        }

        @Test(arguments: WGEXCore.SecureInstallState.all)
        func `only a verified install opens setup's Continue and completes it from the service page`(
            _ result: WGEXCore.SecureInstallState,
        ) async {
            let model = shell(
                service: FakeServiceController(initial: .enabled),
                operations: MacShellOperations(secureInstall: { result }, refreshDaemon: { true }),
            )
            model.daemonHooks.secureInstallStatus = { result }
            model.revisit(.backgroundService)
            await model.refreshService(); await model.verifySecureInstall()
            #expect(model.secureInstall == result)
            #expect(model.canAdvance == (result == .verified))
            #expect(model.preferences.onboardingComplete == (result == .verified))
        }

        @Test
        func `startup persists exclusive options and boot requires secure install`() async throws {
            let root = Self.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let store = ProfileStore(container: root)
            let model = shell(service: FakeServiceController(initial: .enabled), operations: MacShellOperations(
                saveStartup: { profile, option in
                    var updated = profile; updated.macOptions = option.profileOptions
                    try await store.save(updated)
                }, secureInstall: { .verified }, refreshDaemon: { true },
            ))
            await model.saveStartup(.boot)
            #expect(model.startupOption == .off)
            #expect(model.operationMessage?.contains("secure install") == true)
            await model.refreshService(); await model.verifySecureInstall()
            for option in [MacStartupOption.login, .boot, .off] {
                await model.saveStartup(option)
                let profile = try #require(model.selectedProfile)
                let persisted = try await store.load(profile.id)
                #expect(MacStartupOption(options: persisted.macOptions) == option)
                #expect(!(persisted.macOptions.startBeforeLogin && persisted.macOptions.autoConnectAtLogin))
                #expect(model.startupOption == option)
            }
        }
    }

    private extension MacShellTests {
        @Test
        func `a settings edit keeps a value the service reported before it was sent`() async {
            var proposals: [MacGlobalSettings] = []
            let model = shell(operations: MacShellOperations(setGlobalSettings: { proposals.append($0); return $0 }))
            model.globalSetting(\.captiveWindowSeconds).wrappedValue = 600
            var status = TunnelStatus.idle
            status.measuredAt = Self.date
            status.lockdownActive = true
            model.receive(status, at: Self.date)
            for _ in 0 ..< 100 where proposals.isEmpty {
                await Task.yield()
            }
            #expect(proposals.map(\.captiveWindowSeconds) == [600])
            #expect(proposals.map(\.lockdown) == [true])
        }

        @Test
        func `a startup choice whose tunnel is no longer selected or gone is dropped`() async {
            var saved: [UUID] = []
            let model = shell(operations: MacShellOperations(saveStartup: { profile, _ in saved.append(profile.id) }))
            let first = TunnelProfile(name: "First"), second = TunnelProfile(name: "Second")
            model.profiles = [first, second]
            model.selectedProfileID = second.id
            await model.saveStartup(.login, for: first.id)
            #expect(saved.isEmpty)
            model.profiles = [second]
            await model.saveStartup(.login, for: first.id)
            #expect(saved.isEmpty)
            await model.saveStartup(.login, for: second.id)
            #expect(saved == [second.id])
        }

        /// Kill switch off on a hotel network: nothing is blocked, yet apps get no name resolution while the tunnel is not up.
        @Test(arguments: [
            TunnelPhase.preparing(generation),
            .configuring(generation),
            .reasserting(generation, reason: .wake),
            .failed(.timedOut, blockedByPolicy: false, needsSecrets: false),
        ])
        func `sign-in is offered for a tunnel that is not up even when nothing is blocked`(_ phase: TunnelPhase) {
            let model = shell()
            var status = TunnelStatus(phase: phase, protection: .unprotected, transport: nil, health: .idle, recentEvents: [])
            status.activeProfileID = UUID()
            model.receive(status, at: Self.date)
            #expect(model.signInOffered)
        }

        /// The service has stopped trying and holds nothing back: the keys are missing, not a sign-in page.
        @Test
        func `sign-in is not offered to a tunnel without its keys unless traffic is blocked`() {
            let model = shell()
            for blocked in [false, true] {
                var status = TunnelStatus(
                    phase: .failed(.secretsUnavailable, blockedByPolicy: blocked, needsSecrets: true),
                    protection: blocked ? .blocked : .unprotected, transport: nil, health: .idle, recentEvents: [],
                )
                status.activeProfileID = UUID()
                model.receive(status, at: Self.date)
                #expect(model.signInOffered == blocked)
            }
        }

        /// After a stop that failed part-way, or a rolled-back cutover, the phase reads failed while no tunnel is meant to be
        /// up. The service refuses a sign-in window then, so the app does not offer one.
        @Test
        func `sign-in is not offered when no tunnel is meant to be up`() {
            let model = shell()
            model.receive(
                TunnelStatus(
                    phase: .failed(.backendUnavailable, blockedByPolicy: false, needsSecrets: false), protection: .unprotected,
                    transport: nil, health: .idle, recentEvents: [],
                ),
                at: Self.date,
            )
            #expect(!model.signInOffered)
        }

        @Test(arguments: [
            TunnelPhase.idle,
            .active(generation),
            .stopping(generation, reason: .userRequested)
        ])
        func `sign-in is not offered for a tunnel that is idle, up or stopping`(_ phase: TunnelPhase) {
            let model = shell()
            model.receive(
                TunnelStatus(phase: phase, protection: .unprotected, transport: nil, health: .idle, recentEvents: []),
                at: Self.date,
            )
            #expect(!model.signInOffered)
        }

        @Test
        func `sign-in is not offered on a status that cannot be trusted`() {
            let model = shell()
            model.receive(
                TunnelStatus(phase: .preparing(Self.generation), protection: .unknown, transport: nil, health: .idle, recentEvents: []),
                at: Self.date,
            )
            #expect(!model.signInOffered)
        }

        @Test
        func `failed startup write does not change selection`() async {
            let model = shell(operations: MacShellOperations(saveStartup: { _, _ in throw ServiceError.unsupported }))
            await model.saveStartup(.login)
            #expect(model.startupOption == .off)
            #expect(model.operationMessage != nil)
        }

        @Test(arguments: MacSettingsTab.allCases)
        func `settings tabs share persistent preferences`(_ tab: MacSettingsTab) async throws {
            var saved: MacPreferences?
            let model = shell(operations: MacShellOperations(savePreferences: { saved = $0 }))
            model.settingsTab = tab
            model.preferences.global.notifications = false
            await model.savePreferences()
            #expect(model.settingsTab == tab)
            let snapshot = try #require(saved)
            #expect(!snapshot.global.notifications)
            #expect(try JSONDecoder().decode(MacPreferences.self, from: JSONEncoder().encode(snapshot)) == snapshot)
        }

        @Test
        func `fake composition never evaluates real controller factory`() async {
            let root = Self.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            var realConstructions = 0
            let service = FakeServiceController()
            let app = MacAppModel(
                arguments: ["WGEX", "-WGEXFakeBackend"],
                container: root,
                fakeServiceFactory: { service },
                realServiceFactory: {
                    realConstructions += 1
                    return FakeServiceController()
                },
            )
            await app.start()
            defer { app.stopObserving() }
            #expect(app.shell.simulated)
            #expect(realConstructions == 0)
            #expect(app.shell.profiles.isEmpty)
            #expect(app.shell.operationMessage == MacErrorCopy(.fixtureUnavailable).message)
            #expect(app.shell.serviceState == .notRegistered)
            // These are all actions the debug window can perform. It exposes no register action.
            await app.shell.toggleConnection()
            app.shell.quit {}
            #expect(realConstructions == 0)
            #expect(app.shell.serviceState == .notRegistered)
            #expect(service.calls.isEmpty)
        }

        @Test
        func `real host guard refuses before any injected system operation`() async {
            let calls = Mutex(0)
            let controller = ServiceController(operations: .init(
                register: { calls.withLock { $0 += 1 } }, unregister: { calls.withLock { $0 += 1 } },
                status: { calls.withLock { $0 += 1 }; return .enabled }, openApproval: { calls.withLock { $0 += 1 } },
            ), sysctl: NonVM(), isDebugBuild: true)
            await #expect(throws: ServiceError.hostGuard) { try await controller.register() }
            await #expect(throws: ServiceError.hostGuard) { try await controller.unregister() }
            for await state in controller.state {
                #expect(state == .notRegistered); break
            }
            controller.openApproval()
            #expect(calls.withLock { $0 } == 0)
        }

        @Test
        func `shell guard does not even ask controller to register`() async {
            let service = FakeServiceController()
            let model = MacShellModel(dependencies: MacShellDependencies(
                backend: FakeTunnelBackend(),
                service: service,
                simulated: false,
                hostGuarded: true,
            ))
            await model.registerService(); await model.reregisterService(); model.openApproval()
            #expect(service.calls.isEmpty)
            #expect(model.operationMessage == MacShellCopy.hostGuard)
        }

        @Test
        func `captive operations require blocked state and pass duration`() async {
            var duration: Int?
            let model = shell(operations: MacShellOperations(openCaptiveWindow: { duration = $0 }))
            await model.openCaptiveWindow(); #expect(duration == nil)
            model.receive(status(.blocked), at: Self.date)
            await model.openCaptiveWindow(); #expect(duration == 120)
        }

        @Test
        func `no sample is unavailable and event ring is bounded`() async {
            let model = shell()
            await model.sampleStatistics()
            let events = (0 ..< 40).map { _ in TunnelEvent(date: Self.date, kind: .phaseChanged, generation: Self.generation) }
            model.receive(
                TunnelStatus(phase: .idle, protection: .unknown, transport: nil, health: .idle, recentEvents: events),
                at: Self.date,
            )
            #expect(model.status.recentEvents.count == 32)
        }

        @Test
        func `captive expiry closes only after deadline`() async {
            var closes = 0
            let model = shell(operations: MacShellOperations(closeCaptiveWindow: { closes += 1 }))
            model.receive(status(.captiveWindow), at: Self.date)
            await model.closeExpiredCaptiveWindow()
            #expect(closes == 0)
            model.tick(at: Self.date.addingTimeInterval(300))
            await model.closeExpiredCaptiveWindow()
            #expect(closes == 1)
        }

        private static func scratch() -> URL {
            FileManager.default.temporaryDirectory.appendingPathComponent("wgex-mac-test-\(UUID().uuidString)", isDirectory: true)
        }
    }

    private struct NonVM: SysctlReading {
        func integer(named _: String) -> Int64? {
            0
        }
    }

#endif
