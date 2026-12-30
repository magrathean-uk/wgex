// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Observation
    import Synchronization
    import Testing
    import WGEXCore
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    import WGEXProfileStore
    import WGEXTesting
    @testable import WGEXUI

    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacClientShellTests {
        /// A client on the frozen shell clock: no report ages however long the host stalls the test.
        private func frozenClient(_ transport: ShellTransport, build: Int = 10) -> DaemonClient {
            DaemonClient(transport: transport, clientVersion: "1", clientBuild: build, clock: ShellClock.frozen)
        }

        /// Suspends until `condition` holds, waking on the model's own change notifications rather than polling.
        private func until(_ condition: @MainActor () -> Bool) async {
            while !condition() {
                await withCheckedContinuation { (wake: CheckedContinuation<Void, Never>) in
                    withObservationTracking { _ = condition() } onChange: { wake.resume() }
                }
            }
        }

        private func shell(client: DaemonClient, profiles: [TunnelProfile]) -> MacShellModel {
            let shell = MacShellModel(
                dependencies: .init(backend: client, service: FakeServiceController(initial: .enabled), simulated: false),
                profiles: profiles,
            )
            shell.daemonHooks.continuousNow = { ShellClock.continuous }
            shell.daemonHooks.refreshStatus = { try await client.refreshStatus() }
            shell.daemonHooks.stopCurrent = { try await client.stopCurrent() }
            shell.daemonHooks.secureInstallStatus = {
                try await MacDaemonComposition.installState(client.secureInstallStatus())
            }
            return shell
        }

        @Test(arguments: [false, true])
        func `update is user initiated and failures restore the real connection without retrying`(_ afterProgress: Bool) async throws {
            weak var released: MacShellModel?
            do {
                let grants = Mutex(0)
                let transport = ShellTransport()
                let daemon = MacDaemonComposition(
                    transport: transport,
                    clientVersion: "1",
                    clientBuild: 11,
                    secretStore: InMemorySecretStore(),
                    systemOperationsPermitted: true,
                    authorizeSecureInstall: {
                        grants.withLock { $0 += 1 }
                        guard afterProgress else { throw TunnelError.cancelled }
                        return Data([1])
                    },
                )
                let model = shell(client: daemon.client, profiles: [TunnelProfile(name: "Fixture")])
                released = model
                MacDaemonBridge.configure(daemon, shell: model)
                let sawProgress = Mutex(false)
                // Weak: the transport is held through the shell's own client, so a strong capture would keep all three alive.
                await transport.rejectPreparation { [weak model] in
                    guard let model else {
                        Issue.record("The shell was gone before preparation")
                        return
                    }
                    let finishing = await model.updateHandoff == .finishing
                    sawProgress.withLock { $0 = finishing }
                }
                let observation = Task { await MacDaemonBridge.observeConnection(daemon.client, shell: model) }
                _ = try await daemon.client.connect()
                await until { model.updateAvailable }
                #expect(grants.withLock { $0 } == 0)
                await model.finishUpdate()
                #expect(grants.withLock { $0 } == 1)
                #expect(sawProgress.withLock { $0 } == afterProgress)
                #expect(model.updateHandoff == .idle)
                #expect(model.daemonConnection == .connected(daemonBuild: 10))
                await daemon.client.disconnect()
                _ = try await daemon.client.connect()
                for _ in 0 ..< 100 {
                    await Task.yield()
                }
                #expect(grants.withLock { $0 } == 1)
                observation.cancel()
                await observation.value
                await daemon.client.disconnect()
                await model.secureInstallTask?.value
            }
            await expectRelease(of: { released })
        }

        private func expectRelease(of shell: () -> MacShellModel?) async {
            for _ in 0 ..< 1000 where shell() != nil {
                await Task.yield()
            }
            #expect(shell() == nil)
        }

        @Test
        func `relaunch with non first active profile stops daemon intent and reads install evidence`() async throws {
            let first = TunnelProfile(name: "First")
            let active = TunnelProfile(name: "Active")
            let transport = ShellTransport(active: active.id)
            let client = frozenClient(transport)
            let model = shell(client: client, profiles: [first, active])
            let observation = Task { await model.observeTunnel() }
            _ = try await client.connect()
            model.receiveConnection(.connected(daemonBuild: 10))
            await until { model.activeProfileID == active.id && model.secureInstall == .verified }
            #expect(model.activeProfileID == active.id)
            #expect(model.secureInstall == .verified)
            model.busy = true
            #expect(!model.canConnect)
            #expect(model.canToggleActiveConnection)
            await model.toggleActiveConnection()
            model.busy = false
            #expect(await transport.requests.contains(.stopCurrent(reason: .userRequested)))
            model.receiveConnection(.disconnected(lastError: nil))
            #expect(model.secureInstall == .notReporting)
            #expect(model.presentation.verdict == .stale)
            observation.cancel()
            await client.disconnect()
        }

        @Test
        func `missed heartbeat stays unknown while connected and check again cannot freshen cached evidence`() async throws {
            let profile = TunnelProfile(name: "Fixture")
            let transport = ShellTransport(active: profile.id)
            let client = frozenClient(transport)
            let model = shell(client: client, profiles: [profile])
            let observation = Task { await model.observeTunnel() }
            _ = try await client.connect()
            model.receiveConnection(.connected(daemonBuild: 10))
            await transport.ageMeasurement()
            try await client.refreshStatus()
            await until { model.status.notReportingSince != nil }
            // The transport stamps the measurement 20 s before its own wall clock and the model reads the wall clock
            // again on receipt; pin the presenter's clock so host load between the two cannot age the copy.
            let since = try #require(model.status.notReportingSince)
            model.tick(at: since.addingTimeInterval(20))
            #expect(model.presentation.verdict == .unknown)
            #expect(model.presentation.provenanceTitle == MacStrings.statusUnknown)
            #expect(model.presentation.secondary.hasPrefix("Background service has not reported for 20 s"))
            #expect(!model.presentation.colour.isProtectionColour)
            await model.toggleConnection()
            #expect(model.presentation.verdict == .unknown)
            #expect(await transport.requests.filter { $0 == .status }.count == 3)
            observation.cancel()
            await client.disconnect()
        }

        @Test
        func `the window settles on the daemon's active tunnel after the client's replayed launch seed`() async throws {
            let first = TunnelProfile(name: "First"), second = TunnelProfile(name: "Second")
            let transport = ShellTransport(active: second.id)
            let client = frozenClient(transport)
            let model = shell(client: client, profiles: [])
            model.profiles = [first, second, TunnelProfile(name: "Third")]
            model.applyInitialTunnel()
            var seeds = 0
            for await update in client.statusUpdates() {
                model.receive(update, at: Date())
                guard update.measuredAt == nil else { break }
                // StatusBroadcast replays its unreported seed before the client connects.
                seeds += 1
                #expect(model.selectedProfileID == first.id)
                if seeds == 1 {
                    _ = try await client.connect()
                }
            }
            #expect(seeds >= 1)
            #expect(model.selectedProfileID == second.id)
            await client.disconnect()
        }

        @Test
        func `cancel before start acknowledgement fences the pending connect`() async throws {
            let profile = TunnelProfile(name: "Fixture")
            let transport = ShellTransport()
            await transport.pauseInstallation()
            let client = frozenClient(transport)
            let model = shell(client: client, profiles: [profile])
            let observation = Task { await model.observeTunnel() }
            _ = try await client.connect()
            model.receiveConnection(.connected(daemonBuild: 10))
            await until { model.status.measuredAt != nil }
            let connecting = Task { await model.toggleConnection() }
            await transport.untilInstallationPending()
            #expect(model.presentation.action == .cancel)
            #expect(model.canConnect)
            await model.toggleConnection()
            await connecting.value
            #expect(await !transport.requests.contains { $0.kind == .startIntent })
            observation.cancel()
            await client.disconnect()
        }

        @Test
        func `login connect can be cancelled before start acknowledgement`() async throws {
            var profile = TunnelProfile(name: "Login fixture")
            profile.macOptions.autoConnectAtLogin = true
            let transport = ShellTransport()
            await transport.pauseInstallation()
            let client = frozenClient(transport)
            let model = shell(client: client, profiles: [profile])
            let observation = Task { await model.observeTunnel() }
            _ = try await client.connect()
            model.receiveService(.enabled)
            model.receiveConnection(.connected(daemonBuild: 10))
            let connecting = Task { await model.connectAtLogin() }
            await transport.untilInstallationPending()
            #expect(model.busy)
            #expect(model.canConnect)
            #expect(model.presentation.action == .cancel)
            await model.toggleConnection()
            // Cleanup also releases the deliberately failing pre-fix implementation.
            await transport.cancelPendingRequests()
            await connecting.value
            #expect(await !transport.requests.contains { $0.kind == .startIntent })
            observation.cancel()
            await client.disconnect()
        }

        @Test
        func `cancel bypasses busy while start reply is still suspended`() async throws {
            let profile = TunnelProfile(name: "Fixture")
            let transport = ShellTransport()
            let client = frozenClient(transport)
            let model = shell(client: client, profiles: [profile])
            let observation = Task { await model.observeTunnel() }
            _ = try await client.connect()
            model.receiveConnection(.connected(daemonBuild: 10))
            await until { model.status.measuredAt != nil }
            let connecting = Task { await model.toggleConnection() }
            await until { model.status.operationInFlight }
            #expect(model.busy)
            #expect(model.canConnect)
            #expect(model.presentation.action == .cancel)
            await model.toggleConnection()
            #expect(await transport.requests.contains(.stopCurrent(reason: .userRequested)))
            await connecting.value
            observation.cancel()
            await client.disconnect()
        }

        @Test
        func `deactivate during edit restart defeats a late start and does not rearm`() async throws {
            var profile = TunnelProfile(name: "Armed fixture")
            profile.onDemand = .interfaces(.wifiOrEthernet(.anySSID))
            let transport = ShellTransport(active: profile.id)
            await transport.delayStartUntilReleased()
            let client = frozenClient(transport)
            let arms = Mutex(0)
            let model = MacShellModel(
                dependencies: .init(
                    backend: client, service: FakeServiceController(initial: .enabled), simulated: false,
                    operations: .init(armOnDemand: { _ in arms.withLock { $0 += 1 } }),
                ), profiles: [profile],
            )
            model.daemonHooks.stopCurrent = { try await client.stopCurrent() }
            _ = try await client.connect()
            model.receiveConnection(.connected(daemonBuild: 10))
            var active = TunnelStatus.idle
            active.phase = .active(Generation(rawValue: 1)); active.protection = .protected
            active.activeProfileID = profile.id; active.measuredAt = Date()
            model.receive(active, at: Date())
            let restarting = Task { await model.restartRunningTunnel(profile, rearming: true) }
            await transport.untilStartPending()
            await model.toggleMenuTunnel(profile.id)
            #expect(await transport.requests.contains(.stopCurrent(reason: .userRequested)))
            try await transport.releaseLateStart()
            await restarting.value
            #expect(await transport.activeProfile == nil)
            #expect(await transport.requests.contains(.stop(profileID: profile.id, reason: .userRequested)))
            #expect(arms.withLock { $0 } == 0)
            await client.disconnect()
        }
    }

    /// One fixed instant for everything the daemon stamps and the client and shell judge, so freshness is a property of
    /// the test and not of how long the host takes to run it. The sleep only ends by cancellation.
    private nonisolated enum ShellClock {
        static let continuous: TimeInterval = 50000
        static let frozen = XPCClock(now: { continuous }, sleep: { _ in try await Task.sleep(for: .seconds(86400)) })
    }

    private actor ShellTransport: XPCTransport {
        private var callbacks: XPCClientCallbacks?
        private var preparationObserver: (@Sendable () async -> Void)?
        func rejectPreparation(_ observer: @escaping @Sendable () async -> Void) {
            preparationObserver = observer
        }

        private var active: UUID?
        private var sequence: UInt64 = 0
        private var verifiedAt: Date?
        private var verifiedAtContinuous: TimeInterval?
        private var pausedInstall = false
        private var installation: CheckedContinuation<Data, any Error>?
        private var pendingWaiters: [CheckedContinuation<Void, Never>] = []
        /// Returns once a request is suspended at the transport (an install or a start), however the scheduler orders it.
        func untilInstallationPending() async {
            if installation == nil { await waitForPending { self.installation != nil } }
        }

        func untilStartPending() async {
            if start == nil { await waitForPending { self.start != nil } }
        }

        private func waitForPending(_ ready: () -> Bool) async {
            while !ready() {
                await withCheckedContinuation { pendingWaiters.append($0) }
            }
        }

        private func wakeWaiters() {
            let waiters = pendingWaiters
            pendingWaiters = []
            waiters.forEach { $0.resume() }
        }

        func pauseInstallation() {
            pausedInstall = true
        }

        func cancelPendingRequests() {
            installation?.resume(throwing: DaemonError.tunnel(.cancelled)); installation = nil
            start?.resume(throwing: DaemonError.tunnel(.cancelled)); start = nil
        }

        private var measurementAge: TimeInterval = 0
        private var start: CheckedContinuation<Data, any Error>?
        private var lateStart = false
        private var lateStartID: UUID?
        var activeProfile: UUID? { active }
        func delayStartUntilReleased() { lateStart = true }
        func releaseLateStart() throws {
            active = lateStartID
            try start?.resume(returning: WireCodec.encode(Reply.started(Generation(rawValue: 2))))
            start = nil
        }

        private(set) var requests: [Request] = []
        init(active: UUID? = nil) {
            self.active = active
            if active != nil {
                verifiedAt = Date(); verifiedAtContinuous = ShellClock.continuous
            }
        }

        func ageMeasurement() {
            measurementAge = 20
        }

        func connect(callbacks: XPCClientCallbacks) {
            self.callbacks = callbacks
        }

        func invalidate() {
            callbacks = nil; start?.resume(throwing: DaemonError.disconnected); start = nil
        }

        private func status(pending: Bool = false) -> TunnelStatus {
            var status = TunnelStatus.idle
            if active != nil {
                status.phase = pending ? .preparing(Generation(rawValue: 1)) : .active(Generation(rawValue: 1))
                status.protection = pending ? .blocked : .protected
            }
            sequence += 1
            status.sequence = sequence; status.activeProfileID = active; status.operationInFlight = pending
            status.measuredAt = Date().addingTimeInterval(-measurementAge); status.measuredAtContinuous = ShellClock
                .continuous - measurementAge
            status.policyEnforcing = active != nil
            status.verifiedAt = verifiedAt
            status.verifiedAtContinuous = verifiedAtContinuous
            return status
        }

        private func installReply(_ request: Request) throws -> Data {
            switch request {
            case .hello:
                try WireCodec.encode(Reply.hello(.init(
                    daemonVersion: "1",
                    daemonBuild: 10,
                    protocolVersion: Envelope.currentProtocolVersion,
                    minimumClientBuild: 1,
                )))
            default:
                try WireCodec.encode(Reply.secureInstall(.init(
                    state: .verified,
                    bundlePath: "/Applications/WGEX.app",
                    isUnderApplications: true,
                    bundleIdentity: .matched,
                    daemonIdentity: .matched,
                )))
            }
        }

        private func startIntent(_ id: UUID) async throws -> Data {
            if lateStart {
                lateStartID = id
                return try await withCheckedThrowingContinuation { start = $0; wakeWaiters() }
            }
            active = id
            verifiedAt = Date(); verifiedAtContinuous = ShellClock.continuous
            let event = try WireCodec.encode(Event.status(status(pending: true)))
            // Install the reply gate before delivering the preparing event.
            return try await withCheckedThrowingContinuation { continuation in
                start = continuation; wakeWaiters()
                Task { await callbacks?.event(event) }
            }
        }

        private func stopCurrent() throws -> Data {
            active = nil
            try installation?.resume(returning: WireCodec.encode(Reply.profileRevision(1))); installation = nil
            if !lateStart {
                try start?.resume(returning: WireCodec.encode(Reply.error(.tunnel(.cancelled)))); start = nil
            }
            return try WireCodec.encode(Reply.ok)
        }

        func send(_ envelope: Data, secrets _: Data?) async throws -> Data {
            let request = try Envelope.decode(envelope).body
            requests.append(request)
            switch request {
            case .prepareForUpdate:
                await preparationObserver?()
                return try WireCodec.encode(Reply.error(.notAuthorised(.adminRightRequired)))
            case .status: return try WireCodec.encode(Reply.status(status()))
            case .hello, .secureInstallStatus: return try installReply(request)
            case .profileRevision: return try WireCodec.encode(Reply.profileRevision(nil))
            case .installProfileCAS where pausedInstall:
                return try await withCheckedThrowingContinuation { installation = $0; wakeWaiters() }
            case .installProfileCAS: return try WireCodec.encode(Reply.profileRevision(1))
            case let .startIntent(id, _, _): return try await startIntent(id)
            case .stopCurrent: return try stopCurrent()
            case .stop:
                active = nil
                return try WireCodec.encode(Reply.ok)
            default: return try WireCodec.encode(Reply.ok)
            }
        }
    }
#endif
