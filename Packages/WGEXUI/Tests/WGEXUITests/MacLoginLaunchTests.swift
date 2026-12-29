// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import Carbon
    import Testing
    import WGEXCore
    import WGEXTesting
    import WGEXUI

    @MainActor
    private final class ActivationRecorder {
        var flags: [Bool] = []
    }

    @MainActor
    private struct MacLoginLaunchTests {
        @Test func `only an explicit login launch starts the configured login profile`() async throws {
            let backend = FakeTunnelBackend(clock: FakeClock())
            var profile = try EditorFixtures.profile()
            profile.macOptions = MacStartupOption.login.profileOptions
            let service = FakeServiceController()
            let model = MacShellModel(dependencies: .init(
                backend: backend,
                service: service,
                simulated: true,
                operations: .init(refreshDaemon: { true }),
            ), profiles: [profile])
            await model.connectAtLogin()
            #expect(backend.calls.isEmpty)
            service.transition(to: .enabled)
            await model.refreshService()
            await model.connectAtLogin()
            #expect(backend.calls.contains(.install(profile.id)))
            #expect(backend.calls.contains(.start(profile.id, transport: nil)))
        }

        /// The start would be a manual connect, which switches Connect on demand off for good. The service's own status decides:
        /// one from its start-up may not name the armed tunnel yet.
        @Test(arguments: [true, false])
        func `a login launch leaves the decision to an armed tunnel's rules`(armed: Bool) async throws {
            let backend = FakeTunnelBackend(clock: FakeClock())
            var profile = try EditorFixtures.profile()
            profile.macOptions = MacStartupOption.login.profileOptions
            let model = MacShellModel(dependencies: .init(
                backend: backend, service: FakeServiceController(initial: .enabled), simulated: true,
                operations: .init(refreshDaemon: { true }),
            ), profiles: [profile])
            var reads = 0
            model.daemonHooks.currentStatus = {
                reads += 1
                var status = TunnelStatus.idle
                if reads == 1 {
                    status.recoveryFailureReason = .noPrimaryInterface
                } else if armed {
                    status.onDemand = OnDemandStatus(armedProfileID: UUID(), network: .wifi, decision: .disconnect)
                }
                return status
            }
            await model.refreshService()
            await model.connectAtLogin(wait: MacIdleWait(attempts: 3) {})
            #expect(reads == 2)
            #expect(backend.calls.contains(.start(profile.id, transport: nil)) == !armed)
        }

        @Test func `login Apple event detection rejects ordinary launches`() {
            let event = NSAppleEventDescriptor.appleEvent(
                withEventClass: kCoreEventClass,
                eventID: kAEOpenApplication,
                targetDescriptor: nil,
                returnID: AEReturnID(kAutoGenerateReturnID),
                transactionID: AETransactionID(kAnyTransactionID),
            )
            #expect(!MacLoginLaunch.isLoginLaunch(event))
            event.setParam(NSAppleEventDescriptor(enumCode: keyAELaunchedAsLogInItem), forKeyword: keyAEPropData)
            #expect(MacLoginLaunch.isLoginLaunch(event))
            #expect(!MacLoginLaunch.isLoginLaunch(nil))
        }

        // MARK: Menu bar shape: no launch opens the window, the Dock follows its setting alone

        @Test(arguments: [true, false])
        func `the Dock follows Show WGEX in the Dock alone, at a login launch and an ordinary one`(login: Bool) {
            let presentation = MacLaunchPresentation(isLoginLaunch: login)
            #expect(presentation.silent == login)
            #expect(presentation.hidesDock(showDockIcon: false))
            #expect(!presentation.hidesDock(showDockIcon: true))
        }

        @Test func `opening the window ends the silent launch and leaves the Dock as it was`() {
            var presentation = MacLaunchPresentation(isLoginLaunch: true)
            let changed = presentation.windowRequested()
            #expect(changed)
            #expect(!presentation.silent)
            #expect(presentation.hidesDock(showDockIcon: false))
            let again = presentation.windowRequested()
            #expect(!again)
            var ordinary = MacLaunchPresentation(isLoginLaunch: false)
            let ordinaryChanged = ordinary.windowRequested()
            #expect(!ordinaryChanged)
        }

        @Test(arguments: [false, true])
        func `the Dock stays hidden through launch and load, and shows only when the setting is on`(showDockIcon: Bool) async throws {
            var policies: [Bool] = []
            let model = try Self.model(showDockIcon: showDockIcon) { policies.append($0) }
            model.beginLaunch(isLoginLaunch: false)
            // Hidden at once, whatever the setting: it is not known until the preferences load.
            #expect(policies == [true])
            await model.start()
            defer { model.stopObserving() }
            #expect(policies.last == !showDockIcon)
            model.windowRequested()
            #expect(policies.last == !showDockIcon)
        }

        @Test func `a user's old Hide Dock icon value is not read and the Dock icon is off by default`() throws {
            let old = Data(#"{"hideDockIcon":false,"onboardingComplete":true}"#.utf8)
            #expect(try !JSONDecoder().decode(MacPreferences.self, from: old).showDockIcon)
            let chosen = Data(#"{"showDockIcon":true}"#.utf8)
            #expect(try JSONDecoder().decode(MacPreferences.self, from: chosen).showDockIcon)
            #expect(!MacPreferences().showDockIcon)
        }

        @Test func `an ordinary launch never opens the window by itself once setup is done`() async throws {
            let model = try Self.model(showDockIcon: false) { _ in }
            model.willFinishLaunching(event: Self.openEvent(login: false))
            #expect(!model.takePendingWindowOpen())
            await model.start()
            defer { model.stopObserving() }
            #expect(!model.takePendingWindowOpen())
            model.windowRequested()
            #expect(!model.takePendingWindowOpen())
        }

        @Test func `first launch opens the window once for setup, after the preferences load`() async throws {
            let model = try Self.model(showDockIcon: false, onboardingComplete: false) { _ in }
            model.willFinishLaunching(event: Self.openEvent(login: false))
            #expect(!model.takePendingWindowOpen())
            await model.start()
            defer { model.stopObserving() }
            #expect(model.takePendingWindowOpen())
            #expect(!model.takePendingWindowOpen())
            await model.start()
            #expect(!model.takePendingWindowOpen())
        }

        @Test(arguments: [false, true])
        func `a login launch does not open setup by itself, and one reopen asks for it once`(_ visible: Bool) async throws {
            let model = try Self.model(showDockIcon: false, onboardingComplete: false) { _ in }
            model.willFinishLaunching(event: Self.openEvent(login: true))
            await model.start()
            defer { model.stopObserving() }
            #expect(model.launchPresentation.silent)
            #expect(!model.takePendingWindowOpen())
            model.reopenRequested(hasVisibleWindows: visible)
            #expect(!model.launchPresentation.silent)
            var opens = 0
            model.dispatchPendingWindowOpens { opens += 1 }
            #expect(opens == (visible ? 0 : 1))
            #expect(model.pendingWindowOpens == 0)
        }

        @Test func `a launch with no current event settles as ordinary at did-finish and still opens nothing`() throws {
            let model = try Self.model(showDockIcon: false) { _ in }
            #expect(!model.willFinishLaunching(event: nil))
            #expect(model.launchPresentation.silent && !model.launchPresentation.settled)
            #expect(!model.didFinishLaunching(event: nil))
            #expect(model.launchPresentation.settled && !model.launchPresentation.silent)
            #expect(!model.takePendingWindowOpen())
        }

        @Test func `opening a configuration file opens the window on the import even with no window at launch`() throws {
            let model = try Self.model(showDockIcon: false) { _ in }
            model.willFinishLaunching(event: Self.openEvent(login: true))
            let delegate = Self.delegate(model: model, event: nil)
            #expect(!delegate.applicationShouldTerminateAfterLastWindowClosed(NSApplication.shared))
            delegate.application(NSApplication.shared, open: [URL(string: "https://example.net/a.conf") ?? URL(filePath: "/")])
            #expect(model.pendingWindowOpens == 0)
            let file = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-open-\(UUID().uuidString).conf")
            defer { try? FileManager.default.removeItem(at: file) }
            try Data("[Interface]\n".utf8).write(to: file)
            delegate.application(NSApplication.shared, open: [file])
            #expect(model.takePendingWindowOpen())
            #expect(!model.launchPresentation.silent)
            #expect(model.windowEntryPoint == .importTunnel)
        }

        // MARK: Production delegate and open dispatch

        @Test func `the delegate decides a login launch at will-finish-launching alone`() throws {
            var policies: [Bool] = []
            let model = try Self.model(showDockIcon: false) { policies.append($0) }
            let delegate = Self.delegate(model: model, event: Self.openEvent(login: true))
            delegate.applicationWillFinishLaunching(Notification(name: NSApplication.willFinishLaunchingNotification))
            #expect(model.launchPresentation.silent)
            #expect(policies == [true])
            #expect(model.pendingWindowOpens == 0)
        }

        @Test func `the delegate decides an ordinary launch at will-finish-launching and queues no open`() throws {
            var policies: [Bool] = []
            let model = try Self.model(showDockIcon: false) { policies.append($0) }
            let delegate = Self.delegate(model: model, event: Self.openEvent(login: false))
            delegate.applicationWillFinishLaunching(Notification(name: NSApplication.willFinishLaunchingNotification))
            #expect(!model.launchPresentation.silent)
            #expect(policies == [true])
            #expect(model.pendingWindowOpens == 0)
        }

        @Test func `did-finish-launching alone settles a launch that will-finish left undecided`() throws {
            var policies: [Bool] = []
            let model = try Self.model(showDockIcon: false) { policies.append($0) }
            let delegate = Self.delegate(model: model, event: Self.openEvent(login: true))
            delegate.applicationDidFinishLaunching(Notification(name: NSApplication.didFinishLaunchingNotification))
            #expect(model.launchPresentation.silent)
            #expect(model.launchedAtLogin)
            #expect(policies == [true])
            #expect(model.pendingWindowOpens == 0)
        }
    }

    @MainActor
    private extension MacLoginLaunchTests {
        // MARK: Production delegate across both launch stages (event current only at did-finish-launching)

        @Test(arguments: [false, true])
        func `a login event first current at did-finish keeps the launch silent and activates as login`(
            showDockIcon: Bool,
        ) async throws {
            var policies: [Bool] = []
            let model = try Self.model(showDockIcon: showDockIcon) { policies.append($0) }
            let rig = Self.stagedDelegate(model: model, events: [nil, Self.openEvent(login: true)])
            rig.delegate.applicationWillFinishLaunching(Notification(name: NSApplication.willFinishLaunchingNotification))
            #expect(model.launchPresentation.silent)
            #expect(model.pendingWindowOpens == 0)
            rig.delegate.applicationDidFinishLaunching(Notification(name: NSApplication.didFinishLaunchingNotification))
            #expect(model.launchPresentation.silent)
            #expect(model.launchedAtLogin)
            #expect(!model.takePendingWindowOpen())
            #expect(policies == [true])
            await rig.coordinator.didFinishLaunching(isLoginLaunch: false).value
            #expect(rig.activations() == [true])
        }

        @Test(arguments: [false, true])
        func `an ordinary event first current at did-finish opens no window and keeps the Dock setting`(
            showDockIcon: Bool,
        ) async throws {
            var policies: [Bool] = []
            let model = try Self.model(showDockIcon: showDockIcon) { policies.append($0) }
            let rig = Self.stagedDelegate(model: model, events: [nil, Self.openEvent(login: false)])
            rig.delegate.applicationWillFinishLaunching(Notification(name: NSApplication.willFinishLaunchingNotification))
            rig.delegate.applicationDidFinishLaunching(Notification(name: NSApplication.didFinishLaunchingNotification))
            #expect(!model.launchPresentation.silent)
            #expect(!model.launchedAtLogin)
            #expect(model.pendingWindowOpens == 0)
            // Hidden until the setting is known; shown only when the user turned it on.
            #expect(policies == [true])
            await rig.coordinator.didFinishLaunching(isLoginLaunch: true).value
            #expect(rig.activations() == [false])
            await model.start()
            defer { model.stopObserving() }
            #expect(policies.last == !showDockIcon)
        }

        @Test func `no event at either stage is an ordinary launch with no window open`() async throws {
            var policies: [Bool] = []
            let model = try Self.model(showDockIcon: false) { policies.append($0) }
            let rig = Self.stagedDelegate(model: model, events: [nil, nil])
            rig.delegate.applicationWillFinishLaunching(Notification(name: NSApplication.willFinishLaunchingNotification))
            rig.delegate.applicationDidFinishLaunching(Notification(name: NSApplication.didFinishLaunchingNotification))
            #expect(!model.launchPresentation.silent)
            #expect(model.pendingWindowOpens == 0)
            #expect(policies == [true])
            await rig.coordinator.didFinishLaunching(isLoginLaunch: true).value
            #expect(rig.activations() == [false])
            await model.start()
            defer { model.stopObserving() }
            #expect(policies == [true])
        }

        @Test func `a launch decided at will-finish is not re-decided by the did-finish event`() async throws {
            var policies: [Bool] = []
            let model = try Self.model(showDockIcon: false) { policies.append($0) }
            let rig = Self.stagedDelegate(model: model, events: [Self.openEvent(login: true), Self.openEvent(login: false)])
            rig.delegate.applicationWillFinishLaunching(Notification(name: NSApplication.willFinishLaunchingNotification))
            rig.delegate.applicationDidFinishLaunching(Notification(name: NSApplication.didFinishLaunchingNotification))
            #expect(model.launchPresentation.silent)
            #expect(model.pendingWindowOpens == 0)
            await rig.coordinator.didFinishLaunching(isLoginLaunch: false).value
            #expect(rig.activations() == [true])
            await model.start()
            defer { model.stopObserving() }
            // The user then asks for the window: it opens, the login decision stays recorded, the Dock stays hidden.
            #expect(rig.delegate.applicationShouldHandleReopen(NSApplication.shared, hasVisibleWindows: false))
            #expect(!model.launchPresentation.silent)
            #expect(model.launchedAtLogin)
            #expect(model.pendingWindowOpens == 1)
            #expect(policies == [true])
        }

        @Test func `a reopen while the launch is undecided settles it as ordinary before did-finish`() async throws {
            var policies: [Bool] = []
            let model = try Self.model(showDockIcon: false) { policies.append($0) }
            let rig = Self.stagedDelegate(model: model, events: [nil, Self.openEvent(login: true)])
            rig.delegate.applicationWillFinishLaunching(Notification(name: NSApplication.willFinishLaunchingNotification))
            #expect(rig.delegate.applicationShouldHandleReopen(NSApplication.shared, hasVisibleWindows: false))
            rig.delegate.applicationDidFinishLaunching(Notification(name: NSApplication.didFinishLaunchingNotification))
            #expect(!model.launchPresentation.silent)
            #expect(model.pendingWindowOpens == 1)
            await model.start()
            defer { model.stopObserving() }
            #expect(policies == [true])
        }

        @Test func `with the Dock icon on, opening the window after a login launch keeps it shown`() async throws {
            var policies: [Bool] = []
            let model = try Self.model(showDockIcon: true) { policies.append($0) }
            let rig = Self.stagedDelegate(model: model, events: [nil, Self.openEvent(login: true)])
            rig.delegate.applicationWillFinishLaunching(Notification(name: NSApplication.willFinishLaunchingNotification))
            rig.delegate.applicationDidFinishLaunching(Notification(name: NSApplication.didFinishLaunchingNotification))
            await model.start()
            defer { model.stopObserving() }
            model.windowRequested()
            #expect(!model.launchPresentation.silent)
            #expect(policies == [true, false])
        }

        @Test func `the delegate reopen reaches the model and queues one open only without a visible window`() throws {
            let model = try Self.model(showDockIcon: false) { _ in }
            let delegate = Self.delegate(model: model, event: Self.openEvent(login: true))
            delegate.applicationWillFinishLaunching(Notification(name: NSApplication.willFinishLaunchingNotification))
            #expect(delegate.applicationShouldHandleReopen(NSApplication.shared, hasVisibleWindows: true))
            #expect(model.pendingWindowOpens == 0)
            #expect(!model.launchPresentation.silent)
            #expect(delegate.applicationShouldHandleReopen(NSApplication.shared, hasVisibleWindows: false))
            #expect(model.pendingWindowOpens == 1)
        }

        @Test func `the dispatch opens nothing at launch, login or ordinary, and once for a reopen with no window`() throws {
            for login in [true, false] {
                let model = try Self.model(showDockIcon: false) { _ in }
                model.willFinishLaunching(event: Self.openEvent(login: login))
                var opens = 0
                model.dispatchPendingWindowOpens { opens += 1 }
                #expect(opens == 0)
                model.reopenRequested(hasVisibleWindows: true)
                model.dispatchPendingWindowOpens { opens += 1 }
                #expect(opens == 0)
                model.reopenRequested(hasVisibleWindows: false)
                model.dispatchPendingWindowOpens { opens += 1 }
                #expect(opens == 1)
                #expect(model.pendingWindowOpens == 0)
            }
        }

        private static func delegate(model: MacAppModel, event: NSAppleEventDescriptor?) -> MacApplicationDelegate {
            let delegate = MacApplicationDelegate(currentEvent: { event })
            delegate.launch = { model.willFinishLaunching(event: $0) }
            delegate.finishLaunch = { model.didFinishLaunching(event: $0) }
            delegate.reopen = { model.reopenRequested(hasVisibleWindows: $0) }
            delegate.openFiles = { model.openFiles($0) }
            return delegate
        }

        /// The delegate wired as WGEXMacApp wires it, serving one event per launch stage and recording the
        /// login flag the activation pass receives.
        private static func stagedDelegate(
            model: MacAppModel, events: [NSAppleEventDescriptor?],
        ) -> (delegate: MacApplicationDelegate, coordinator: MacAppActivationCoordinator, activations: () -> [Bool]) {
            var queue = events
            let delegate = MacApplicationDelegate(currentEvent: { queue.isEmpty ? nil : queue.removeFirst() })
            delegate.launch = { model.willFinishLaunching(event: $0) }
            delegate.finishLaunch = { model.didFinishLaunching(event: $0) }
            delegate.reopen = { model.reopenRequested(hasVisibleWindows: $0) }
            delegate.openFiles = { model.openFiles($0) }
            let recorder = ActivationRecorder()
            let coordinator = MacAppActivationCoordinator(isActive: { false }) { recorder.flags.append($0) }
            delegate.activation = coordinator
            return (delegate, coordinator, { recorder.flags })
        }

        private static func openEvent(login: Bool) -> NSAppleEventDescriptor {
            let event = NSAppleEventDescriptor.appleEvent(
                withEventClass: kCoreEventClass,
                eventID: kAEOpenApplication,
                targetDescriptor: nil,
                returnID: AEReturnID(kAutoGenerateReturnID),
                transactionID: AETransactionID(kAnyTransactionID),
            )
            if login {
                event.setParam(NSAppleEventDescriptor(enumCode: keyAELaunchedAsLogInItem), forKeyword: keyAEPropData)
            }
            return event
        }

        private static func model(
            showDockIcon: Bool, onboardingComplete: Bool = true, applyDockPolicy: @escaping (Bool) -> Void,
        ) throws -> MacAppModel {
            let root = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-login-\(UUID().uuidString)")
            var preferences = MacPreferences()
            preferences.showDockIcon = showDockIcon
            preferences.onboardingComplete = onboardingComplete
            return MacAppModel(
                arguments: ["-WGEXFakeBackend"],
                container: root,
                fakeServiceFactory: { WGEXTesting.FakeServiceController(initial: .enabled) },
                preferencesLoader: { preferences },
                applyDockPolicy: applyDockPolicy,
            )
        }
    }
#endif
