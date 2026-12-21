// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    import WGEXUI

    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacTextMenuTests {
        private let date = Date(timeIntervalSince1970: 1_800_000_000)
        private let generation = Generation(rawValue: 1)

        private enum State: CaseIterable {
            case active, inactive, activating, reconnecting, blocked, signIn, unknown
        }

        private func profile() throws -> TunnelProfile {
            var profile = TunnelProfile(name: "Home")
            profile.interface.addresses = try [IPAddressRange("10.8.0.2/24"), IPAddressRange("fd00:8::2/64")]
            profile.interface.dns = try [DNSServer("10.8.0.1"), DNSServer("fd00:8::1")]
            profile.interface.mtu = 1420
            profile.peers = try [.init(
                publicKey: profile.interface.publicKey,
                allowedIPs: [.allIPv4],
                endpoint: Endpoint("saved.example:51820"),
            )]
            return profile
        }

        private func phase(_ state: State) -> TunnelPhase {
            switch state {
            case .active, .unknown: .active(generation)
            case .inactive: .idle
            case .activating: .preparing(generation)
            case .reconnecting: .reasserting(generation, reason: .wake)
            case .blocked: .failed(.backendUnavailable, blockedByPolicy: true, needsSecrets: false)
            case .signIn: .captiveWindow(generation, expires: date.addingTimeInterval(272))
            }
        }

        private func protection(_ state: State) -> ProtectionState {
            switch state {
            case .active: .protected
            case .inactive, .activating, .reconnecting: .unprotected
            case .blocked: .blocked
            case .signIn: .captiveWindow(expires: date.addingTimeInterval(272))
            case .unknown: .unknown
            }
        }

        private func shell(_ state: State = .active, backend: FakeTunnelBackend = FakeTunnelBackend()) throws -> MacShellModel {
            let profile = try profile()
            var status = TunnelStatus(phase: phase(state), protection: protection(state), transport: nil, health: .idle, recentEvents: [])
            status.activeProfileID = state == .inactive ? nil : profile.id
            status.measuredAt = date
            return MacShellModel(
                dependencies: .init(backend: backend, service: FakeServiceController(), simulated: true),
                profiles: [profile, TunnelProfile(name: "Cabin")],
                status: status,
                now: date,
            )
        }

        private func sample(_ model: MacShellModel, at seconds: Double, received: UInt64, sent: UInt64 = 0) throws -> TunnelStatistics {
            let key = try #require(model.profiles.first?.interface.publicKey)
            return try TunnelStatistics(
                generation: 1,
                sampledAt: date.addingTimeInterval(seconds),
                interfaceName: "utun7",
                listenPort: nil,
                peers: [.init(
                    publicKey: key,
                    endpoint: Endpoint("203.0.113.7:51820"),
                    lastHandshake: date.addingTimeInterval(-18),
                    rxBytes: received,
                    txBytes: sent,
                    persistentKeepalive: nil,
                )],
            )
        }

        private func expectedTitle(_ state: State) -> String {
            switch state {
            case .active: "Status: Active"
            case .inactive: "Status: Inactive"
            case .activating: "Status: Activating…"
            case .reconnecting: "Status: Reconnecting…"
            case .blocked: "Status: Traffic blocked"
            case .signIn: "Status: Unprotected for 4:32"
            case .unknown: "Status: Unknown"
            }
        }

        @Test(arguments: State.allCases)
        private func `every menu state is native text with the same footer`(_ state: State) throws {
            let model = try shell(state)
            try model.receiveStatistics(sample(model, at: 0, received: 1200))
            let controller = MacTextMenuController(model: model, now: { date }, perform: { _ in })
            let items = controller.menu.items
            #expect(items.first?.title == expectedTitle(state))
            #expect(items.first?.isEnabled == false)
            #expect(items.first?.action == nil)
            #expect(items.allSatisfy { $0.view == nil && $0.image == nil && $0.submenu == nil })
            #expect(items.suffix(5).filter { !$0.isSeparatorItem }.map(\.title) ==
                ["Manage Tunnels…", "Import Tunnels from File…", "About WGEX", "Quit WGEX"])
            #expect(items.last?.keyEquivalent == "q")
            #expect(items.last?.keyEquivalentModifierMask == .command)
            let tunnels = items.filter { ["Home", "Cabin"].contains($0.title) }
            #expect(tunnels.map(\.title) == ["Home", "Cabin"])
            #expect(tunnels.first?.state == (state == .inactive ? .off : .on))
            #expect(tunnels.first?.isEnabled == true)
            #expect(tunnels.last?.isEnabled == (state != .unknown))
            let details = items.filter { $0.indentationLevel == 1 }
            #expect(details.count == (state == .active ? 5 : state == .activating || state == .reconnecting ? 3 : 0))
            #expect(details.allSatisfy { !$0.isEnabled && $0.action == nil })
            let action = items.first { $0.identifier?.rawValue == "stateAction" }
            switch state {
            case .blocked: #expect(action?.title == "Sign In to This Network…")
            case .signIn: #expect(action?.title == "End Sign-In Now")
            case .unknown: #expect(action?.title == "Open WGEX…")
            default: #expect(action == nil)
            }
        }

        @Test func `active details use measured endpoint saved configuration and app rates`() throws {
            let model = try shell()
            model.profiles[0].protection.killSwitch = true
            try model.receiveStatistics(sample(model, at: -2, received: 1000, sent: 100))
            try model.receiveStatistics(sample(model, at: 0, received: 3000, sent: 300))
            // Browsing another tunnel in the window must not steal the menu's active statistics.
            model.selectedProfileID = model.profiles.last?.id
            let rows = MacMenuPresentation(model: model).rows.filter { $0.indentation == 1 }
            #expect(rows.map(\.title) == [
                "Kill Switch: On", "Endpoint: 203.0.113.7:51820", "Handshake: 18 s ago",
                "Download: 1.0 kB/s (3.0 kB)", "Upload: 100 B/s (300 B)",
            ])
        }

        @Test(arguments: [State.activating, .reconnecting])
        private func `activating shows the saved endpoint until a measured address arrives`(_ state: State) throws {
            let model = try shell(state)
            #expect(MacMenuPresentation(model: model).rows.filter { $0.indentation == 1 }.map(\.title) ==
                ["Kill Switch: Off", "Endpoint: saved.example:51820", "Waiting for the server to answer"])
            try model.receiveStatistics(sample(model, at: 0, received: 0))
            #expect(MacMenuPresentation(model: model).rows.contains { $0.title == "Endpoint: 203.0.113.7:51820" })
            let empty = try shell(state)
            empty.profiles[0].peers[0].endpoint = nil
            #expect(MacMenuPresentation(model: empty).rows.contains { $0.title == "Endpoint: Unavailable" })
        }

        @Test func `absent configuration is omitted and missing live values say unavailable`() throws {
            let model = try shell()
            model.profiles[0].interface.addresses = try [IPAddressRange("10.8.0.2"), IPAddressRange("10.8.0.3")]
            model.profiles[0].interface.dns = []
            model.profiles[0].interface.mtu = nil
            let rows = MacMenuPresentation(model: model).rows
            // Addresses, DNS and MTU are window values; the menu keeps a few measurements.
            #expect(!rows.contains { $0.title.hasPrefix("DNS") || $0.title.hasPrefix("Address") || $0.title.hasPrefix("MTU") })
            #expect(rows.contains { $0.title == "Endpoint: Unavailable" })
            #expect(rows.contains { $0.title == "Download: Unavailable (Unavailable)" })
            #expect(!rows.contains { $0.title.contains("saved.example") })
        }

        @Test(arguments: [
            (SystemDNSRoute.tunnel, "DNS: System resolver, through the tunnel"),
            (.outsideTunnel, "DNS: System resolver, outside the tunnel"),
        ])
        func `DNS-free menu details leave the resolver route to the window`(_ route: SystemDNSRoute, _ want: String) throws {
            var dnsFree = try profile()
            dnsFree.interface.dns = []
            var status = TunnelStatus(phase: phase(.active), protection: .protected, transport: nil, health: .idle, recentEvents: [])
            status.activeProfileID = dnsFree.id
            status.measuredAt = date
            status.systemDNSRoute = route
            let model = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: [dnsFree], status: status, now: date,
            )
            let rows = MacMenuPresentation(model: model).rows.filter { $0.indentation == 1 }
            #expect(!rows.contains { $0.title == want || $0.title.hasPrefix("DNS") })
        }

        @Test func `refresh timer updates the open menu in place and stops on close`() throws {
            let model = try shell()
            var now = date
            var fire: (@MainActor () -> Void)?
            var cancelled = 0
            var visibility: [Bool] = []
            let controller = MacTextMenuController(model: model, now: { now }, schedule: { interval, callback in
                #expect(interval == 2)
                fire = callback
                return { cancelled += 1 }
            }, visibility: { visibility.append($0) }, perform: { _ in })
            controller.menuWillOpen(controller.menu)
            controller.menuWillOpen(controller.menu)
            let item = try #require(controller.menu.items
                .first { $0.identifier?.rawValue == "\(model.profiles[0].id.uuidString).download" })
            try model.receiveStatistics(sample(model, at: 0, received: 1000))
            try model.receiveStatistics(sample(model, at: 2, received: 5000))
            now = date.addingTimeInterval(2)
            fire?()
            #expect(controller.menu.items.contains { $0 === item })
            #expect(item.title == "Download: 2.0 kB/s (5.0 kB)")
            now = date.addingTimeInterval(8)
            fire?()
            #expect(item.title == "Download: Unavailable (Unavailable)")
            now = date.addingTimeInterval(30)
            fire?()
            // An old report keeps the word and shows its age.
            #expect(controller.menu.items.first?.title == "Status: Unknown, last report 30 s ago")
            #expect(!controller.menu.items.contains { $0.indentationLevel == 1 })
            #expect(controller.menu.items.first { $0.title == "Home" }?.state == .on)
            controller.menuDidClose(controller.menu)
            #expect(cancelled == 1)
            #expect(visibility == [true, false])
            #expect(!controller.isOpen)
            let closedTitle = controller.menu.items.first?.title
            now = date
            fire?()
            #expect(controller.menu.items.first?.title == closedTitle)
            controller.menuWillOpen(controller.menu)
            controller.menuDidClose(controller.menu)
            #expect(cancelled == 2)
        }

        @Test func `native timer fires in the event tracking run loop and cancellation stops it`() {
            var fires = 0
            let cancel = MacTextMenuController.timer(interval: 0.01) { fires += 1 }
            let deadline = Date().addingTimeInterval(1)
            while fires == 0, Date() < deadline {
                _ = RunLoop.main.run(mode: .eventTracking, before: deadline)
            }
            #expect(fires > 0)
            cancel()
            let count = fires
            _ = RunLoop.main.run(mode: .eventTracking, before: Date().addingTimeInterval(0.03))
            #expect(fires == count)
        }

        @Test func `sign in countdown refreshes and unknown recovers without reopening`() throws {
            let model = try shell(.signIn)
            var now = date
            let controller = MacTextMenuController(model: model, now: { now }, perform: { _ in })
            now = date.addingTimeInterval(2)
            controller.refresh()
            #expect(controller.menu.items.first?.title == "Status: Unprotected for 4:30")
            model.receiveConnection(.disconnected(lastError: nil))
            controller.refresh()
            #expect(controller.menu.items.first?.title == "Status: Unknown, last report 2 s ago")
            var status = model.status
            status.phase = .active(generation)
            status.protection = .protected
            status.measuredAt = now
            model.receive(status, at: now)
            controller.refresh()
            #expect(controller.menu.items.first?.title == "Status: Active")
        }
    }

    private extension MacTextMenuTests {
        @Test func `native state actions and footer dispatch the named commands`() throws {
            _ = NSApplication.shared
            for (state, expected) in [(State.blocked, MacMenuPresentation.Command.signIn), (.signIn, .endSignIn), (.unknown, .open)] {
                let model = try shell(state)
                var commands: [MacMenuPresentation.Command] = []
                let controller = MacTextMenuController(model: model, now: { date }, perform: { commands.append($0) })
                let action = try #require(controller.menu.items.firstIndex { $0.identifier?.rawValue == "stateAction" })
                controller.menu.performActionForItem(at: action)
                #expect(commands == [expected])
                for id in ["manage", "import", "about", "quit"] {
                    let index = try #require(controller.menu.items.firstIndex { $0.identifier?.rawValue == id })
                    controller.menu.performActionForItem(at: index)
                }
                #expect(Array(commands.suffix(4)) == [.manage, .importFile, .about, .quit])
            }
        }

        @Test func `native item dispatch permits the active tunnel when reporting becomes unknown`() throws {
            _ = NSApplication.shared
            let model = try shell()
            var commands: [MacMenuPresentation.Command] = []
            let controller = MacTextMenuController(model: model, now: { date }, perform: { commands.append($0) })
            let index = try #require(controller.menu.items.firstIndex { $0.title == "Home" })
            controller.menu.performActionForItem(at: index)
            #expect(commands == [.tunnel(model.profiles[0].id)])
            model.receiveConnection(.disconnected(lastError: nil))
            controller.menu.performActionForItem(at: index)
            #expect(commands.count == 2)
        }

        @Test func `unknown active tunnel can be stopped from the menu`() async throws {
            let backend = FakeTunnelBackend()
            let model = try shell(.unknown, backend: backend)
            let id = model.profiles[0].id
            await model.toggleMenuTunnel(id)
            #expect(backend.calls.contains(.stop(id)))
        }

        @Test func `an unticked on demand tunnel is explicitly activated by the standard menu`() async throws {
            let backend = FakeTunnelBackend()
            let model = try shell(.inactive, backend: backend)
            model.profiles[0].onDemand = .interfaces(.wifiOrEthernet(.exceptSSIDs(["Home"])))
            let id = model.profiles[0].id
            await model.toggleMenuTunnel(id)
            #expect(backend.calls.contains(.install(id)))
            #expect(backend.calls.contains(.start(id, transport: nil)))
            #expect(model.operationMessage == nil)
        }
    }

    private extension MacTextMenuTests {
        @Test func `ticked tunnel deactivates and another tunnel stops the previous first`() async throws {
            let backend = FakeTunnelBackend()
            let model = try shell(backend: backend)
            let first = model.profiles[0]
            let second = model.profiles[1]
            model.daemonHooks.stopCurrent = { try await backend.stop(first.id) }
            await model.toggleMenuTunnel(first.id)
            #expect(backend.calls.contains(.stop(first.id)))
            await model.toggleMenuTunnel(second.id)
            let stop = try #require(backend.calls.lastIndex(of: .stop(first.id)))
            let start = try #require(backend.calls.firstIndex(of: .start(second.id, transport: nil)))
            #expect(stop < start)
            model.receiveConnection(.disconnected(lastError: nil))
            let count = backend.calls.count
            await model.toggleMenuTunnel(first.id)
            #expect(backend.calls.count == count + 1)
            #expect(backend.calls.last == .stop(first.id))
        }

        /// M04-T34 (rc9 sitting): one activation of the trial's menu row stopped its tunnel, which the daemon turns into the
        /// trial's rollback, and traffic left without the tunnel. The trial is shown, and only an explicit End Trial ends it.
        @Test(arguments: [nil, false, true] as [Bool?])
        func `one menu activation does not end an armed cutover trial`(_ answer: Bool?) async throws {
            let backend = FakeTunnelBackend()
            let deadline = date.addingTimeInterval(600)
            let model = try shell(backend: backend)
            var armed = model.status
            armed.cutover = .armed(deadline: deadline)
            model.receive(armed, at: date)
            let first = model.profiles[0]
            let second = model.profiles[1]
            model.daemonHooks.stopCurrent = { try await backend.stop(first.id) }
            var asked: [Date?] = []
            if let answer {
                model.confirmEndingTrial = { asked.append($0); return answer }
            }
            let rows = MacMenuPresentation(model: model).rows
            #expect(rows.map(\.id).prefix(2) == ["status", "trial"])
            #expect(rows.first { $0.id == "trial" }?.command == nil)
            await model.toggleMenuTunnel(first.id)
            await model.toggleMenuTunnel(second.id)
            await model.toggleActiveConnection()
            switch answer {
            case nil:
                #expect(asked.isEmpty)
                #expect(model.operationMessage == MacStrings.trialRunning)
            case false?:
                #expect(asked == [deadline, deadline, deadline])
                #expect(model.operationMessage == nil)
            case true?:
                #expect(asked.first == deadline)
            }
            #expect(backend.calls.contains(.stop(first.id)) == (answer == true))
            #expect(backend.calls.contains(.start(second.id, transport: nil)) == (answer == true))
        }

        /// M04-T34 review: Register Again unregistered the running service while a trial was armed, and the replacement
        /// service rolled the trial back at startup. It asks first; the dialog's default keeps the trial.
        @Test(arguments: [nil, false, true] as [Bool?])
        func `register again asks before it ends an armed cutover trial`(_ answer: Bool?) async throws {
            let deadline = date.addingTimeInterval(600)
            var status = try shell().status
            status.cutover = .armed(deadline: deadline)
            let service = FakeServiceController(initial: .enabled)
            let model = try MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: service, simulated: true),
                profiles: [profile()], status: status, now: date,
            )
            var asked: [Date?] = []
            if let answer {
                model.confirmEndingTrial = { asked.append($0); return answer }
            }
            await model.reregisterService()
            #expect(asked == (answer == nil ? [] : [deadline]))
            #expect(service.calls.contains(.unregister) == (answer == true))
            #expect(model.operationMessage == (answer == nil ? MacStrings.trialRunning : nil))
        }

        /// M04-T34 review: the CLI armed a trial while the window's Activate still awaited its report, and Cancel stopped
        /// the trial without asking. M04-T37: the service refuses the guarded stop while a trial is armed, and the window asks
        /// then; End Trial ends the trial explicitly and the guarded stop is sent again. The unguarded stop is never used.
        @Test(arguments: [nil, false, true] as [Bool?])
        func `cancel asks when the service refuses the stop for a trial armed since the last report`(_ answer: Bool?) async throws {
            let deadline = date.addingTimeInterval(600)
            let trial = UUID()
            let model = try shell(.activating)
            var armed = true
            var guardedStops = 0
            var unguardedStops = 0
            var ended: [UUID] = []
            model.daemonHooks.stopCurrent = { unguardedStops += 1 }
            model.daemonHooks.stopCurrentUnlessTrial = {
                guardedStops += 1
                if armed {
                    throw MacTrialArmedRefusal(deadline: deadline, trial: trial)
                }
            }
            model.daemonHooks.endTrial = { ended.append($0); armed = false }
            var asked: [Date?] = []
            if let answer {
                model.confirmEndingTrial = { asked.append($0); return answer }
            }
            #expect(model.status.cutover == nil)
            await model.toggleActiveConnection()
            #expect(asked == (answer == nil ? [] : [deadline]))
            #expect(ended == (answer == true ? [trial] : []))
            #expect(guardedStops == (answer == true ? 2 : 1))
            #expect(unguardedStops == 0)
            #expect(model.operationMessage == (answer == nil ? MacStrings.trialRunning : nil))
            #expect(model.pendingAction == nil)
        }

        /// REV-M04-T34b: a status read that failed suppressed Disconnect and Cancel. With the service's guard no read comes
        /// first, so a tunnel that is not in a trial is always stopped, without a prompt.
        @Test(arguments: [false, true])
        func `disconnect and cancel stop a tunnel that is not in a trial when the status read fails`(_ activating: Bool) async throws {
            let model = try shell(activating ? .activating : .active)
            var guardedStops = 0
            model.daemonHooks.currentStatus = { throw TunnelError.backendUnavailable }
            model.daemonHooks.stopCurrentUnlessTrial = { guardedStops += 1 }
            model.daemonHooks.endTrial = { _ in Issue.record("a trial was ended") }
            model.confirmEndingTrial = { _ in
                Issue.record("asked without a trial")
                return false
            }
            await model.toggleActiveConnection()
            #expect(guardedStops == 1)
            #expect(model.operationMessage == nil)
        }

        /// M04-T37: Register Again asks the service for its unregister lease first. While a trial is armed it is refused and
        /// the prompt appears, though the last report shows no trial; End Trial ends the trial explicitly, the lease is asked
        /// again, and only then is the service unregistered.
        @Test(arguments: [nil, false, true] as [Bool?])
        func `register again asks when the service refuses its unregister lease`(_ answer: Bool?) async throws {
            let deadline = date.addingTimeInterval(600)
            let service = FakeServiceController(initial: .enabled)
            let model = try MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: service, simulated: true),
                profiles: [profile()], status: shell().status, now: date,
            )
            let trial = UUID()
            var armed = true
            var leases = 0
            var ended: [UUID] = []
            model.daemonHooks.quiesceForUnregister = {
                leases += 1
                if armed {
                    throw MacTrialArmedRefusal(deadline: deadline, trial: trial)
                }
            }
            model.daemonHooks.endTrial = { ended.append($0); armed = false }
            var asked: [Date?] = []
            if let answer {
                model.confirmEndingTrial = { asked.append($0); return answer }
            }
            await model.reregisterService()
            #expect(asked == (answer == nil ? [] : [deadline]))
            #expect(ended == (answer == true ? [trial] : []))
            #expect(leases == (answer == true ? 2 : 1))
            #expect(service.calls.contains(.unregister) == (answer == true))
        }

        /// M04-T37: a service that cannot grant the lease (an older build, one not connected) leaves a fresh read to decide,
        /// and a fresh reply without a trial is never replaced by an older armed report (REV-M04-T34b Low). A trial the
        /// fresh read shows is asked about and ended by the name it reports.
        @Test
        func `register again without the lease follows a fresh read before the last report`() async throws {
            let deadline = date.addingTimeInterval(600)
            var reported = try shell().status
            reported.cutover = .armed(deadline: deadline)
            let fresh = try shell().status
            let service = FakeServiceController(initial: .enabled)
            let model = try MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: service, simulated: true),
                profiles: [profile()], status: reported, now: date,
            )
            model.daemonHooks.quiesceForUnregister = { throw TunnelError.backendUnavailable }
            var ended: [UUID] = []
            model.daemonHooks.endTrial = { ended.append($0) }
            model.daemonHooks.currentStatus = { fresh }
            var asked: [Date?] = []
            model.confirmEndingTrial = { asked.append($0); return true }
            await model.reregisterService()
            #expect(asked.isEmpty)
            #expect(service.calls.filter { $0 == .unregister }.count == 1)
            let trial = UUID()
            var armed = fresh
            armed.cutover = .armed(deadline: deadline)
            armed.cutoverTrialID = trial
            model.daemonHooks.currentStatus = { armed }
            await model.reregisterService()
            #expect(asked == [deadline])
            #expect(ended == [trial])
            #expect(service.calls.filter { $0 == .unregister }.count == 2)
        }

        /// M04-T37 fix round 1 (REV-M04-T37 Blocker): neither the lease nor a status read answers, and the last report shows
        /// no trial. WGEX cannot know whether one is armed, so it asks explicitly (Cancel is the default) and never falls
        /// back to the last report; Register Again stays possible as the repair path.
        @Test(arguments: [nil, false, true] as [Bool?])
        func `register again asks explicitly when the service answers neither the lease nor a read`(_ answer: Bool?) async throws {
            let service = FakeServiceController(initial: .enabled)
            let model = try MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: service, simulated: true),
                profiles: [profile()], status: shell().status, now: date,
            )
            #expect(model.status.cutover == nil)
            model.daemonHooks.quiesceForUnregister = { throw TunnelError.backendUnavailable }
            model.daemonHooks.endTrial = { _ in Issue.record("a trial was ended") }
            model.daemonHooks.currentStatus = { throw TunnelError.backendUnavailable }
            model.confirmEndingTrial = { _ in
                Issue.record("asked about a trial no read showed")
                return true
            }
            var asked = 0
            if let answer {
                model.confirmRegisterAgainUnreached = { asked += 1; return answer }
            }
            await model.reregisterService()
            #expect(asked == (answer == nil ? 0 : 1))
            #expect(service.calls.contains(.unregister) == (answer == true))
            #expect(model.operationMessage == (answer == nil ? MacStrings.registerAgainUnreachedWarning : nil))
        }

        /// M04-T37 fix round 1 (REV-M04-T37 Medium): the lease is confirmed still held just before the unregister. A lease
        /// that lapsed, or a service that restarted, since it was granted is asked for again; one never held again stops
        /// Register Again with the busy copy and nothing unregistered.
        @Test(arguments: [false, true])
        func `register again asks for the lease again when it is no longer held`(_ heldOnRetry: Bool) async throws {
            let service = FakeServiceController(initial: .enabled)
            let model = try MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: service, simulated: true),
                profiles: [profile()], status: shell().status, now: date,
            )
            var leases = 0
            var checks = 0
            model.daemonHooks.quiesceForUnregister = { leases += 1 }
            model.daemonHooks.unregisterLeaseHeld = {
                checks += 1
                return heldOnRetry && checks > 1
            }
            model.daemonHooks.endTrial = { _ in Issue.record("a trial was ended") }
            await model.reregisterService()
            #expect(leases == (heldOnRetry ? 2 : 3))
            #expect(service.calls.filter { $0 == .unregister }.count == (heldOnRetry ? 1 : 0))
            #expect(model.operationMessage == (heldOnRetry ? nil : MacErrorCopy(.busy, protection: model.status.protection).message))
        }

        /// M04-T37 fix round 1 (REV-M04-T37 Blocker): End Trial names the trial the prompt showed, from the last report or
        /// the service's refusal. When the service refuses because that trial was confirmed, replaced or is gone, the status
        /// is refreshed, the user told, and nothing is sent again.
        @Test(arguments: [false, true])
        func `end trial names the trial shown and a changed trial is never retried`(_ reported: Bool) async throws {
            let deadline = date.addingTimeInterval(600)
            let trial = UUID()
            var status = try shell(.active).status
            if reported {
                status.cutover = .armed(deadline: deadline)
                status.cutoverTrialID = trial
            }
            let model = try MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: [profile()], status: status, now: date,
            )
            var guardedStops = 0
            var refreshes = 0
            var ended: [UUID] = []
            model.daemonHooks.stopCurrentUnlessTrial = {
                guardedStops += 1
                throw MacTrialArmedRefusal(deadline: deadline, trial: trial)
            }
            model.daemonHooks.refreshStatus = { refreshes += 1 }
            model.daemonHooks.endTrial = { id in
                ended.append(id)
                throw MacTrialChangedRefusal()
            }
            model.confirmEndingTrial = { _ in true }
            await model.toggleActiveConnection()
            #expect(ended == [trial])
            #expect(guardedStops == (reported ? 0 : 1))
            #expect(refreshes == 1)
            #expect(model.operationMessage == MacStrings.trialChanged)
            #expect(model.pendingAction == nil)
        }
    }
#endif
