// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXDaemonProtocol

private struct RecoveringDispatcherTests {
    @Test
    func `shorter captive window still requires admin during recovery`() async throws {
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(
            service: service,
            daemonVersion: "test",
            daemonBuild: 10,
            minimumClientBuild: 1,
            authorisation: .init(isConsoleUser: { _ in true }),
        )
        await dispatcher.setRecovering(true)
        let transport = try await handshaken(dispatcher)
        var settings = MacGlobalSettings.defaults; settings.captiveWindowSeconds = 60
        #expect(try await call(transport, .setGlobalSettings(settings)) == .error(.notAuthorised(.adminRightRequired)))
        #expect(try await call(transport, .performSecureInstall) == .error(.notAuthorised(.adminRightRequired)))
        #expect(try await call(transport, .setStartBeforeLoginIntent(profileID: service.profile, enabled: false)) == .ok)
        let foreign = try await handshaken(dispatcher, uid: 502)
        #expect(try await call(foreign, .removeProfile(service.profile, purgeSecrets: false)) == .error(.notAuthorised(.notOwner)))
    }

    @Test
    func `recovery gate admits only reads stops and tightening settings`() async throws {
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(
            service: service,
            daemonVersion: "test",
            daemonBuild: 10,
            minimumClientBuild: 1,
            authorisation: DaemonAuthorisation(isConsoleUser: { _ in true }, hasAdminRight: { _, _ in true }),
        )
        await dispatcher.setRecovering(true)
        let transport = try await handshaken(dispatcher)
        for request in [Request.status, .secureInstallStatus, .stopCurrent(reason: .userRequested)] {
            #expect(try await call(transport, request) != .error(.recovering))
        }
        #expect(try await call(transport, .subscribeEvents(includeLogs: false)) == .ok)
        #expect(try await call(transport, .performSecureInstall) == .ok)
        var tighter = MacGlobalSettings.defaults; tighter.lockdown = true; tighter.allowLAN = false
        #expect(try await call(transport, .setGlobalSettings(tighter)) == .ok)
        tighter.captiveWindowSeconds = 60
        #expect(try await call(transport, .setGlobalSettings(tighter)) == .ok)
        for request in [
            Request.statistics,
            .logs(since: nil, limit: 1),
            .prepareForUpdate,
            .openCaptiveWindow(seconds: 10),
        ] {
            #expect(try await call(transport, request) == .error(.recovering))
        }
        var looser = MacGlobalSettings.defaults; looser.captiveWindowSeconds = 600
        #expect(try await call(transport, .setGlobalSettings(looser)) == .error(.recovering))
        await dispatcher.setRecovering(false)
        #expect(try await call(transport, .statistics) == .ok)
    }

    /// P4: the first start after a daemon restart arrived while recovery was still running and was refused, then accepted seconds later.
    @Test
    func `start during recovery waits for recovery then runs`() async throws {
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(
            service: service, daemonVersion: "test", daemonBuild: 10, minimumClientBuild: 1,
            authorisation: .init(isConsoleUser: { _ in true }),
        )
        await dispatcher.setRecovering(true)
        let transport = try await handshaken(dispatcher)
        let start = Request.startIntent(profileID: service.profile, transport: nil, hasSecrets: false)
        async let reply = call(transport, start)
        try await pollUntil("the start is held") { await !dispatcher.hold.waiters.isEmpty }
        #expect(await service.calls.isEmpty) // held, not served early
        await dispatcher.setRecovering(false)
        #expect(try await reply == .started(Generation(rawValue: 42)))
        #expect(await service.calls == [start])
    }

    /// A cancel (or stop) that arrives while a start is held is the user's later intent: the start must never reach the
    /// controller, or the tunnel would connect after the user cancelled.
    @Test(arguments: [Request.stopCurrent(reason: .userRequested), .disarmOnDemand(profileID: UUID()), .abortCutover])
    func `a stop that arrives while a start is held refuses the start`(laterIntent: Request) async throws {
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(
            service: service, daemonVersion: "test", daemonBuild: 10, minimumClientBuild: 1,
            authorisation: .init(isConsoleUser: { _ in true }),
        )
        await dispatcher.setRecovering(true)
        let transport = try await handshaken(dispatcher)
        let start = Request.startIntent(profileID: service.profile, transport: nil, hasSecrets: false)
        async let held = call(transport, start)
        try await pollUntil("the start is held") { await !dispatcher.hold.waiters.isEmpty }
        _ = try await call(transport, laterIntent)
        await dispatcher.setRecovering(false)
        #expect(try await held == .error(.recovering))
        #expect(await !service.calls.contains(start))
        // A start sent after the stop is a new intent and runs.
        #expect(try await call(transport, start) == .started(Generation(rawValue: 42)))
    }

    /// An abort that names a trial is about that armed trial only, never about a start that is still held.
    @Test
    func `only an abort that names no trial ends a held start`() {
        #expect(DaemonDispatcher.endsIntent(.abortCutover))
        #expect(!DaemonDispatcher.endsIntent(.abortCutover, namesTrial: true))
        #expect(DaemonDispatcher.endsIntent(.stopCurrent(reason: .userRequested), namesTrial: true))
    }

    /// The fence wait and the recovery wait share one deadline fixed on arrival: the client's 30 s budget minus the margin
    /// the start itself needs. The refusal comes within it, so the client always gets a reply before its own deadline.
    @Test
    func `a held start is refused within its shared deadline`() async throws {
        let elapsed = Mutex(0.0)
        let longest = Mutex(Duration.zero)
        let clock = XPCClock(
            now: { elapsed.withLock { $0 } },
            sleep: { bound in
                longest.withLock { $0 = max($0, bound) }
                elapsed.withLock { $0 += Double(bound.components.seconds) } // every wait runs to its bound
            },
        )
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(
            service: service, daemonVersion: "test", daemonBuild: 10, minimumClientBuild: 1,
            authorisation: .init(isConsoleUser: { _ in true }), clock: clock,
        )
        await dispatcher.armStartupFence(StartupFence()) // never opens
        await dispatcher.setRecovering(true)
        let transport = try await handshaken(dispatcher)
        let start = Request.startCutover(profileID: service.profile, confirmWithin: 600, hasSecrets: false)
        #expect(try await call(transport, start) == .error(.recovering))
        let client = RequestDeadline.duration(for: start)
        #expect(elapsed.withLock { $0 } <= Double(client.components.seconds - DaemonDispatcher.startMargin.components.seconds))
        #expect(longest.withLock { $0 } <= client - DaemonDispatcher.startMargin)
        #expect(await service.calls.isEmpty)
        #expect(await dispatcher.hold.waiters.isEmpty)
    }

    /// The recovery wait gets what the fence wait left of the shared deadline, not ten seconds of its own.
    @Test(.timeLimit(.minutes(1)))
    func `a slow first publication leaves the recovery wait only the rest of the deadline`() async throws {
        let elapsed = Mutex(0.0)
        let waits = AsyncStream<(Duration, CheckedContinuation<Void, any Error>)>.makeStream()
        let clock = XPCClock(now: { elapsed.withLock { $0 } }, sleep: { bound in
            try await withCheckedThrowingContinuation { waits.continuation.yield((bound, $0)) }
        })
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(
            service: service, daemonVersion: "test", daemonBuild: 10, minimumClientBuild: 1,
            authorisation: .init(isConsoleUser: { _ in true }), clock: clock,
        )
        let fence = StartupFence()
        await dispatcher.armStartupFence(fence)
        await dispatcher.setRecovering(true)
        let transport = try await handshaken(dispatcher)
        let start = Request.startCutover(profileID: service.profile, confirmWithin: 600, hasSecrets: false)
        let held = Task { try await call(transport, start) }
        var sleeps = waits.stream.makeAsyncIterator()
        let first = try #require(await sleeps.next())
        #expect(first.0 == .seconds(15))
        elapsed.withLock { $0 = 12 }
        fence.open(first: nil)
        let second = try #require(await sleeps.next())
        first.1.resume(throwing: CancellationError()) // The fence's timer, cancelled when the fence opened.
        #expect(second.0 == .seconds(3))
        elapsed.withLock { $0 = 14.9 }
        #expect(await dispatcher.hold.waiters.count == 1)
        elapsed.withLock { $0 = 15 }
        second.1.resume()
        #expect(try await held.value == .error(.recovering))
        #expect(await service.calls.isEmpty)
        #expect(await dispatcher.hold.waiters.isEmpty)
    }

    /// With only the recovery to wait for, the wait is at most ten seconds.
    @Test
    func `a held start waits at most ten seconds for recovery`() async throws {
        let longest = Mutex(Duration.zero)
        let clock = XPCClock(now: { 0 }, sleep: { bound in longest.withLock { $0 = max($0, bound) } })
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(
            service: service, daemonVersion: "test", daemonBuild: 10, minimumClientBuild: 1,
            authorisation: .init(isConsoleUser: { _ in true }), clock: clock,
        )
        await dispatcher.setRecovering(true)
        let transport = try await handshaken(dispatcher)
        let start = Request.startIntent(profileID: service.profile, transport: nil, hasSecrets: false)
        #expect(try await call(transport, start) == .error(.recovering))
        #expect(longest.withLock { $0 } == .seconds(10))
        #expect(await service.calls.isEmpty)
    }
}
