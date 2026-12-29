// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXDaemonProtocol

/// What one subscriber received, in order. `marker` is a statistics sample with no scope, which every subscriber gets: once
/// it has arrived, everything published before it has been delivered or withheld.
private final class EventRecorder: Sendable {
    /// Nil stands for a delivery that could not be decoded: it reached the subscriber, so it must not look withheld.
    private let events = Mutex<[Event?]>([])

    var callbacks: XPCClientCallbacks {
        XPCClientCallbacks(event: { [self] data in
            let event = try? WireCodec.decode(Event.self, from: data)
            events.withLock { $0.append(event) }
        })
    }

    static let marker = Event.statistics(TunnelStatistics(
        generation: 1, sampledAt: Date(timeIntervalSince1970: 0), interfaceName: nil, listenPort: nil, peers: [],
    ))

    var received: [String] {
        events.withLock { $0 }.map { event in
            switch event {
            case let .log(line)?: line.message
            case .status?: "status"
            case .statistics?: "marker"
            case nil: "undecodable"
            default: "unexpected"
            }
        }
    }

    /// The events up to the marker; gives up after about five seconds, and the caller's comparison then fails.
    func drained() async throws -> [String] {
        for _ in 0 ..< 1000 {
            let snapshot = received
            if snapshot.contains("marker") {
                return snapshot
            }
            try await Task.sleep(for: .milliseconds(5))
        }
        return received
    }
}

private struct DispatcherTests {
    @Test
    func `impostor rejected before decode or controller dispatch`() async {
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(service: service, daemonVersion: "1", daemonBuild: 10, minimumClientBuild: 5)
        let transport = InMemoryXPCTransport(daemon: dispatcher, peer: testPeer(accepted: false))
        await #expect(throws: DaemonError.unauthorised) { try await transport.connect(callbacks: .init()) }
        #expect(await service.calls.isEmpty)
    }

    @Test
    func `hello gates requests and both build floors`() async throws {
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(service: service, daemonVersion: "1", daemonBuild: 10, minimumClientBuild: 5)
        let transport = InMemoryXPCTransport(daemon: dispatcher, peer: testPeer())
        try await transport.connect(callbacks: .init())
        #expect(try await call(transport, .status) == .error(.handshakeRequired))
        #expect(try await call(transport, .hello(clientVersion: "old", clientBuild: 4)) == .error(.appTooOld))
        guard case .hello = try await call(transport, .hello(clientVersion: "1", clientBuild: 10)) else {
            Issue.record("Handshake failed"); return
        }
        #expect(try await call(transport, .status).isMeasuredIdle)
        let rolledBack = DaemonDispatcher(
            service: service,
            daemonVersion: "1",
            daemonBuild: 9,
            minimumClientBuild: 5,
            minimumDaemonBuild: 10,
        )
        let other = InMemoryXPCTransport(daemon: rolledBack, peer: testPeer())
        try await other.connect(callbacks: .init())
        #expect(try await call(other, .hello(clientVersion: "1", clientBuild: 10)) == .error(.downgradeDetected))
        var future = Envelope(body: .hello(clientVersion: "1", clientBuild: 10))
        future.protocolVersion = Envelope.currentProtocolVersion + 1
        let bytes = try await transport.send(WireCodec.encode(future), secrets: nil)
        #expect(try WireCodec.decode(Reply.self, from: bytes) == .error(.unsupportedProtocolVersion(Envelope.currentProtocolVersion + 1)))
    }

    @Test
    func `token bucket rejects sixty fifth request and keeps connection usable`() async throws {
        let time = Mutex<TimeInterval>(0)
        let clock = XPCClock(now: { time.withLock { $0 } }, sleep: { _ in })
        let dispatcher = DaemonDispatcher(
            service: DispatcherService(),
            daemonVersion: "1",
            daemonBuild: 10,
            minimumClientBuild: 1,
            clock: clock,
        )
        let transport = try await handshaken(dispatcher)
        for _ in 0 ..< 63 {
            #expect(try await call(transport, .status).isMeasuredIdle)
        }
        #expect(try await call(transport, .status) == .error(.rateLimited))
        time.withLock { $0 = 1 }
        #expect(try await call(transport, .status).isMeasuredIdle)
    }

    @Test
    func `envelope payload and secrets bounds are enforced`() async throws {
        let dispatcher = DaemonDispatcher(service: DispatcherService(), daemonVersion: "1", daemonBuild: 10, minimumClientBuild: 1)
        let transport = try await handshaken(dispatcher)
        let over = Data(count: WireCodec.maximumMessageSize + 1)
        let reply = try await transport.send(over, secrets: nil)
        #expect(try WireCodec.decode(Reply.self, from: reply) == .error(.messageTooLarge(over.count)))
        let payload = Data(count: DaemonDispatcher.maximumPayloadSize + 1)
        #expect(try await call(transport, .startIntent(profileID: UUID(), transport: nil, hasSecrets: true), secrets: payload)
            == .error(.messageTooLarge(payload.count)))
        #expect(try await call(transport, .status, secrets: Data([1])) == .error(.malformedMessage))
        let oversized = Request.hello(
            clientVersion: String(repeating: "x", count: DaemonDispatcher.maximumPayloadSize + 1),
            clientBuild: 10,
        )
        guard case .error(.messageTooLarge) = try await call(transport, oversized) else { Issue.record("Payload accepted"); return }
    }

    @Test
    func `logs and diagnostic scopes stay within caller uid`() async throws {
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(service: service, daemonVersion: "1", daemonBuild: 10, minimumClientBuild: 1)
        let transport = try await handshaken(dispatcher)
        guard case let .logs(lines) = try await call(transport, .logs(since: nil, limit: 100)) else { Issue.record("No logs"); return }
        #expect(lines.count == 2)
        #expect(!lines.contains { $0.profileID == service.otherProfile })
        _ = try await call(
            transport,
            .diagnostics(.init(includeLogs: true, since: nil, profileIDs: [service.profile, service.otherProfile])),
        )
        #expect(await service.contexts.last?.visibleProfileIDs == [service.profile])
        #expect(await service.calls.last == .diagnostics(.init(includeLogs: true, since: nil, profileIDs: [service.profile])))
        let other = try await handshaken(dispatcher, uid: 999)
        _ = try await call(other, .diagnostics(.init(includeLogs: true, since: nil, profileIDs: [])))
        #expect(await service.contexts.last?.visibleProfileIDs == [])
        _ = try await call(transport, .statistics)
        #expect(await service.contexts.last?.visibleProfileIDs == [], "a polled read collects no profile list")
        #expect(try await call(other, .status) == .error(.notAuthorised(.notOwner)))
    }

    @Test
    func `subscription count and uid log filtering`() async throws {
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(service: service, daemonVersion: "1", daemonBuild: 10, minimumClientBuild: 1)
        let recorder = EventRecorder()
        let first = try await handshaken(dispatcher, callbacks: recorder.callbacks)
        #expect(try await call(first, .subscribeEvents(includeLogs: true)) == .ok)
        var retained: [InMemoryXPCTransport] = []
        for _ in 1 ..< 16 {
            let next = try await handshaken(dispatcher)
            #expect(try await call(next, .subscribeEvents(includeLogs: false)) == .ok)
            retained.append(next)
        }
        let excess = try await handshaken(dispatcher)
        #expect(try await call(excess, .subscribeEvents(includeLogs: true)) == .error(.subscriptionLimit))
        await dispatcher.publish(
            .log(.init(date: Date(), category: "test", message: "other", profileID: service.otherProfile)),
            profileID: nil,
        )
        await dispatcher.publish(.log(.init(date: Date(), category: "test", message: "own", profileID: service.profile)), profileID: nil)
        await dispatcher.publish(EventRecorder.marker, profileID: nil)
        #expect(try await recorder.drained() == ["own", "marker"])
        await first.invalidate()
        #expect(try await call(excess, .subscribeEvents(includeLogs: true)) == .ok)
        #expect(retained.count == 15)
    }

    @Test
    func `status and log events stay with the user they belong to`() async throws {
        let service = DispatcherService()
        let dispatcher = DaemonDispatcher(service: service, daemonVersion: "1", daemonBuild: 10, minimumClientBuild: 1)
        let owner = EventRecorder(), withoutLogs = EventRecorder(), second = EventRecorder()
        let transports = try await [
            handshaken(dispatcher, callbacks: owner.callbacks),
            handshaken(dispatcher, callbacks: withoutLogs.callbacks),
            handshaken(dispatcher, uid: 502, callbacks: second.callbacks),
        ]
        for (transport, includeLogs) in zip(transports, [true, false, true]) {
            #expect(try await call(transport, .subscribeEvents(includeLogs: includeLogs)) == .ok)
        }
        await dispatcher.publish(.log(.init(date: Date(), category: "test", message: "own", profileID: service.profile)), profileID: nil)
        // The owner comes from the profile in one status and is named by the controller in the other.
        await dispatcher.publish(.status(.idle), profileID: service.profile)
        await dispatcher.publish(.status(.idle), profileID: nil, ownerUID: 501)
        await dispatcher.publish(EventRecorder.marker, profileID: nil)
        #expect(try await owner.drained() == ["own", "status", "status", "marker"])
        #expect(try await withoutLogs.drained() == ["status", "status", "marker"])
        #expect(try await second.drained() == ["marker"])
    }

    @Test
    func `overlapping stop reaches the service while start suspends`() async throws {
        let service = DispatcherService()
        await service.setWaiting()
        let policy = DaemonAuthorisation(isConsoleUser: { _ in true })
        let dispatcher = DaemonDispatcher(
            service: service,
            daemonVersion: "1",
            daemonBuild: 10,
            minimumClientBuild: 1,
            authorisation: policy,
        )
        let transport = try await handshaken(dispatcher)
        let first = Task { try await call(transport, .startIntent(profileID: service.profile, transport: nil, hasSecrets: false)) }
        defer { Task { await service.release() } } // Also on failure.
        try await pollUntil("the start reaches the service") { await service.waiting != nil }
        #expect(try await call(transport, .stop(profileID: service.profile, reason: .userRequested)) == .ok)
        await service.release()
        #expect(try await first.value == .started(Generation(rawValue: 42)))
    }
}

#if os(macOS)
    /// The object a real XPC connection calls, which the in-memory transport of the other tests bypasses.
    @Suite(.timeLimit(.minutes(1)))
    private struct DaemonExportTests {
        private func export(accepted: Bool = true) -> DaemonExport {
            let dispatcher = DaemonDispatcher(service: DispatcherService(), daemonVersion: "1", daemonBuild: 10, minimumClientBuild: 1)
            return DaemonExport(
                daemon: dispatcher,
                accepted: Task {
                    guard accepted else { throw DaemonError.unauthorised }
                    return try await dispatcher.accept(peer: testPeer(), callbacks: .init())
                },
                afterUpdateReply: {},
                afterReplies: { $0() },
            )
        }

        private func send(_ bytes: Data, to export: DaemonExport) async throws -> Reply {
            let reply = await withCheckedContinuation { (continuation: CheckedContinuation<Data, Never>) in
                export.send(bytes) { continuation.resume(returning: $0) }
            }
            return try WireCodec.decode(Reply.self, from: reply)
        }

        private let hello = Envelope(body: .hello(clientVersion: "1", clientBuild: 10))

        /// The client tells an update to finish from a damaged message by this.
        @Test func `another protocol version is named and a damaged message is malformed`() async throws {
            for version in [Envelope.currentProtocolVersion - 1, Envelope.currentProtocolVersion + 1] {
                var other = hello
                other.protocolVersion = version
                #expect(try await send(WireCodec.encode(other), to: export()) == .error(.unsupportedProtocolVersion(version)))
            }
            #expect(try await send(Data([1, 2, 3]), to: export()) == .error(.malformedMessage))
        }

        @Test func `a start on the plain method is refused and a hello is answered`() async throws {
            let start = Envelope(body: .startIntent(profileID: UUID(), transport: nil, hasSecrets: false))
            #expect(try await send(start.encoded(), to: export()) == .error(.malformedMessage))
            guard case let .hello(reply) = try await send(hello.encoded(), to: export()) else { Issue.record("no hello"); return }
            #expect(reply.daemonBuild == 10)
        }

        private enum Method: CaseIterable { case send, start, login, subscribe, arm }

        /// The method the client uses for `kind`. The four others carry secrets or change what the connection is for.
        private static func method(for kind: RequestKind) -> Method {
            switch kind {
            case .startIntent, .startCutover: .start
            case .setStartBeforeLoginIntent: .login
            case .subscribeEvents: .subscribe
            case .armOnDemand: .arm
            default: .send
            }
        }

        private func call(_ method: Method, _ bytes: Data, secrets: Data, on export: DaemonExport) async throws -> Reply {
            let reply = await withCheckedContinuation { (continuation: CheckedContinuation<Data, Never>) in
                let answer: @Sendable (Data) -> Void = { continuation.resume(returning: $0) }
                switch method {
                case .send: export.send(bytes, reply: answer)
                case .start: export.start(bytes, secrets: secrets, reply: answer)
                case .login: export.setStartBeforeLogin(bytes, secrets: secrets, reply: answer)
                case .subscribe: export.subscribe(bytes, reply: answer)
                case .arm: export.armOnDemand(bytes, secrets: secrets, reply: answer)
                }
            }
            return try WireCodec.decode(Reply.self, from: reply)
        }

        /// A request on another method would skip that method's contract, so it must not reach the dispatcher at all.
        @Test(arguments: RequestSamples.all)
        func `every request passes only through its own method, with secrets only where the method takes them`(
            request: Request,
        ) async throws {
            let own = Self.method(for: request.kind), secrets = Data([7])
            for method in Method.allCases {
                let daemon = ReceivingDaemon()
                let export = DaemonExport(
                    daemon: daemon, accepted: Task { try await daemon.accept(peer: testPeer(), callbacks: .init()) },
                    afterUpdateReply: {}, afterReplies: { _ in },
                )
                let reply = try await call(method, Envelope(body: request).encoded(), secrets: secrets, on: export)
                #expect(reply == (method == own ? .ok : .error(.malformedMessage)), "\(request.kind) on \(method)")
                let carried: Data? = method == .send || method == .subscribe ? nil : secrets
                #expect(await daemon.secrets == (method == own ? [carried] : []), "\(request.kind) on \(method)")
            }
        }

        @Test func `a connection that was not accepted answers disconnected`() async throws {
            #expect(try await send(hello.encoded(), to: export(accepted: false)) == .error(.disconnected))
        }
    }
#endif
