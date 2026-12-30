// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

@Suite(.timeLimit(.minutes(1)))
private struct UpdateHandoffTests {
    @Test
    func `compatible older daemon admits preparation before registration, and approval ends the hand-off`() async throws {
        let transport = ScriptedStatusTransport(daemonBuild: 9)
        let client = DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10, minimumDaemonBuild: 1)
        _ = try await client.connect()
        let states = Mutex<[UpdateHandoffState]>([])
        let service = BootoutService(register: .stay(.requiresApproval))
        let outcome = try await DaemonUpdateHandoff.run(
            client: client,
            service: service,
            currentBuild: 10,
            grant: Data([1]),
            changed: { value in states.withLock { $0.append(value) } },
        )
        #expect(outcome == .needsApproval)
        #expect(await transport.requests.contains(.prepareForUpdate))
        #expect(await transport.preparationHadGrant)
        #expect(service.calls == ["unregister", "register"])
        #expect(states.withLock { $0 } == [.finishing, .needsApproval])
        await client.disconnect()
    }

    @Test
    func `preparation failure after progress keeps the real client connected and never registers`() async {
        let transport = ScriptedStatusTransport(daemonBuild: 9)
        await transport.failUpdatePreparation()
        let client = DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10)
        let states = Mutex<[UpdateHandoffState]>([])
        let service = BootoutService()
        await #expect(throws: DaemonError.notAuthorised(.adminRightRequired)) {
            try await DaemonUpdateHandoff.run(
                client: client,
                service: service,
                currentBuild: 10,
                grant: Data([1]),
                changed: { value in states.withLock { $0.append(value) } },
            )
        }
        #expect(states.withLock { $0 } == [.finishing])
        #expect(await transport.preparationHadGrant)
        #expect(service.calls.isEmpty)
        #expect(await client.currentConnectionState() == .connected(daemonBuild: 9))
        await client.disconnect()
    }

    @Test
    func `an unregister that never calls back still ends registered once the daemon is gone`() async throws {
        let service = BootoutService(unregister: .hangAfterBootout)
        defer { service.release() }
        let states = try await handoff(service, limits: UpdateHandoffLimits(
            unregister: .seconds(60), registration: .seconds(5), statusPoll: .milliseconds(10),
        ))
        #expect(service.calls == ["unregister", "register"])
        #expect(states == [.finishing, .ready])
    }

    @Test
    func `an unregister that never calls back times out and registration goes ahead`() async throws {
        let service = BootoutService(unregister: .hang)
        defer { service.release() }
        let states = try await handoff(service, limits: UpdateHandoffLimits(
            unregister: .milliseconds(100), registration: .seconds(5), statusPoll: .milliseconds(10),
        ))
        #expect(service.calls == ["unregister", "register"])
        #expect(states == [.finishing, .ready])
    }

    @Test
    func `a register that always fails is reported after the bounded tries`() async {
        let service = BootoutService(register: .fail(.system(code: 22)))
        await #expect(throws: ServiceError.system(code: 22)) {
            _ = try await handoff(service, limits: Self.fast)
        }
        #expect(service.calls == ["unregister", "register", "register", "register"])
    }

    @Test
    func `a first register failure is retried and the hand-off finishes`() async throws {
        let service = BootoutService(register: .failFirst(1, .system(code: 1)))
        let states = try await handoff(service, limits: Self.fast)
        #expect(service.calls == ["unregister", "register", "register"])
        #expect(states == [.finishing, .ready])
    }

    @Test
    func `a host-guard refusal is not retried`() async {
        let service = BootoutService(register: .fail(.hostGuard))
        await #expect(throws: ServiceError.hostGuard) {
            _ = try await handoff(service, limits: Self.fast)
        }
        #expect(service.calls == ["unregister", "register"])
    }

    @Test
    func `the ordinary path registers once without waiting`() async throws {
        let service = BootoutService()
        let clock = ContinuousClock()
        let start = clock.now
        let states = try await handoff(service, limits: Self.patient)
        // Any wait would last a 60 s limit; half of that tells waiting from machine load.
        #expect(service.calls == ["unregister", "register"])
        #expect(service.registeredFrom == [.notRegistered])
        #expect(states == [.finishing, .ready])
        #expect(clock.now - start < .seconds(30))
    }

    @Test
    func `a status still registered after unregister delays the first register`() async throws {
        let service = BootoutService(unregister: .returnsBeforeBootout)
        let run = Task { try await handoff(service, limits: Self.patient) }
        while service.calls.isEmpty {
            await Task.yield()
        }
        try await Task.sleep(for: .milliseconds(300))
        #expect(service.calls == ["unregister"])
        service.transition(to: .notRegistered)
        let states = try await run.value
        #expect(service.calls == ["unregister", "register"])
        #expect(service.registeredFrom == [.notRegistered])
        #expect(states == [.finishing, .ready])
    }

    @Test
    func `a bootout that never shows registers after the bound`() async throws {
        let service = BootoutService(unregister: .returnsBeforeBootout)
        let states = try await handoff(service, limits: Self.fast)
        #expect(service.calls == ["unregister", "register"])
        #expect(service.registeredFrom == [.enabled])
        #expect(states == [.finishing, .ready])
    }

    @Test
    func `a final register failure leaves the controller able to register again`() async throws {
        let system = SystemServiceFake(failures: 3)
        let controller = ServiceController(operations: system.operations, isDebugBuild: false)
        await #expect(throws: ServiceError.system(code: 1)) {
            _ = try await handoff(controller, limits: Self.fast)
        }
        #expect(system.registerCalls == 3)
        #expect(controller.lastRegisterFailure == SystemErrorIdentity(domain: "SMAppServiceErrorDomain", code: 1))
        var states = controller.state.makeAsyncIterator()
        #expect(await states.next() == .notRegistered)
        try await controller.register()
        #expect(system.registerCalls == 4)
        #expect(await states.next() == .enabled)
    }

    @Test
    func `a registration that never reaches enabled or approval times out`() async {
        let service = BootoutService(register: .stay(.notRegistered))
        await #expect(throws: DaemonError.disconnected) {
            _ = try await handoff(service, limits: Self.fast)
        }
    }

    @Test
    func `an unregister failure with the daemon still registered never registers`() async {
        let service = BootoutService(unregister: .fail(.system(code: 3)))
        await #expect(throws: ServiceError.system(code: 3)) {
            _ = try await handoff(service, limits: Self.fast)
        }
        #expect(service.calls == ["unregister"])
    }

    @Test
    func `an unregister failure after the daemon is gone still registers`() async throws {
        let service = BootoutService(unregister: .failAfterBootout(.system(code: 3)))
        let states = try await handoff(service, limits: Self.fast)
        #expect(service.calls == ["unregister", "register"])
        #expect(states == [.finishing, .ready])
    }

    /// The older daemon has stopped its tunnel and left; launchd starts it again only for a connection, so one is made.
    @Test
    func `a hand-off that fails with the old service still registered connects to it again`() async {
        let service = BootoutService(unregister: .fail(.system(code: 3)))
        let transport = ScriptedStatusTransport(daemonBuild: 9)
        let client = DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10, minimumDaemonBuild: 1)
        await #expect(throws: ServiceError.system(code: 3)) {
            try await DaemonUpdateHandoff.run(
                client: client, service: service, currentBuild: 10, grant: Data([1]), limits: Self.fast, changed: { _ in },
            )
        }
        #expect(await transport.requests.filter { $0.kind == .hello }.count == 2)
        #expect(await client.currentConnectionState() == .connected(daemonBuild: 9))
        await client.disconnect()
    }

    /// Register Again uses the same steps: unregister can return before launchd has removed the daemon.
    @Test
    func `register again waits for the removal before it registers`() async throws {
        let service = BootoutService(unregister: .returnsBeforeBootout)
        let run = Task { try await DaemonUpdateHandoff.reregister(service, limits: Self.patient) }
        while service.calls.isEmpty {
            await Task.yield()
        }
        try await Task.sleep(for: .milliseconds(100))
        #expect(service.calls == ["unregister"])
        service.transition(to: .notRegistered)
        try await run.value
        #expect(service.calls == ["unregister", "register"])
        #expect(service.registeredFrom == [.notRegistered])
    }

    @Test
    func `register again retries a failed register and ends when approval is needed`() async throws {
        let retried = BootoutService(register: .failFirst(1, .system(code: 1)))
        try await DaemonUpdateHandoff.reregister(retried, limits: Self.fast)
        #expect(retried.calls == ["unregister", "register", "register"])
        let pending = BootoutService(unregister: .hang, register: .stay(.requiresApproval))
        defer { pending.release() }
        try await DaemonUpdateHandoff.reregister(pending, limits: Self.fast)
        #expect(pending.calls == ["unregister", "register"])
    }

    @Test
    func `a fake released before its unregister parks does not strand the call`() async throws {
        let service = BootoutService(unregister: .hang)
        service.release()
        service.release()
        try await service.unregister()
        #expect(service.calls == ["unregister"])
    }

    // MARK: A daemon of an older protocol version

    /// The daemon in the field refuses every envelope but its own version's, and says only that it cannot read it.
    @Test(arguments: [Envelope.currentProtocolVersion - 1, ProtocolCompatibility.oldestHandoverProtocolVersion])
    func `a daemon of an older protocol version is reported outdated and steps aside in its own version`(_ version: Int) async throws {
        let transport = OlderProtocolTransport(protocolVersion: version, build: 9)
        let client = DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10, minimumDaemonBuild: 1)
        await #expect(throws: DaemonClientError.serviceOutdated(daemonBuild: 9, protocolVersion: version)) {
            try await client.connect()
        }
        #expect(await client.currentConnectionState() == .disconnected(lastError: .serviceOutdated))
        // Nothing but the greeting reaches such a daemon outside the hand-over.
        #expect(await transport.served.map(\.kind) == [.hello])

        let service = BootoutService()
        let states = Mutex<[UpdateHandoffState]>([])
        let outcome = try await DaemonUpdateHandoff.run(
            client: client, service: service, currentBuild: 10, grant: Data([1]), limits: Self.fast,
            changed: { value in states.withLock { $0.append(value) } },
        )
        #expect(outcome == .ready)
        #expect(states.withLock { $0 } == [.finishing, .ready])
        #expect(await transport.served.map(\.kind) == [.hello, .hello, .hello, .prepareForUpdate])
        #expect(await transport.preparationGrant == Data([1]))
        #expect(service.calls == ["unregister", "register"])
        await client.disconnect()
    }

    @Test
    func `a daemon that is not older keeps the first refusal`() async {
        for (version, build) in [(Envelope.currentProtocolVersion + 1, 11), (Envelope.currentProtocolVersion - 1, 10)] {
            let transport = OlderProtocolTransport(protocolVersion: version, build: build)
            let client = DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10, minimumDaemonBuild: 1)
            await #expect(throws: DaemonError.malformedMessage) { try await client.connect() }
            #expect(await client.currentConnectionState() == .disconnected(lastError: .protocolMismatch))
            #expect(await !transport.served.contains(.prepareForUpdate))
        }
    }

    private static let fast = UpdateHandoffLimits(
        unregister: .milliseconds(100), registration: .milliseconds(150), statusPoll: .milliseconds(10),
        bootout: .milliseconds(100), registerAttempts: 3, registerRetryPause: .milliseconds(10),
    )
}

private extension UpdateHandoffTests {
    /// Bounds far longer than any test waits, so finishing quickly shows that nothing waited for them.
    private static let patient = UpdateHandoffLimits(
        unregister: .seconds(60), registration: .seconds(60), statusPoll: .milliseconds(10),
        bootout: .seconds(60), registerAttempts: 3, registerRetryPause: .seconds(60),
    )

    private func handoff(_ service: any ServiceControlling, limits: UpdateHandoffLimits) async throws -> [UpdateHandoffState] {
        let transport = ScriptedStatusTransport(daemonBuild: 9)
        let client = DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10, minimumDaemonBuild: 1)
        defer { Task { await client.disconnect() } }
        let states = Mutex<[UpdateHandoffState]>([])
        try await DaemonUpdateHandoff.run(
            client: client, service: service, currentBuild: 10, grant: Data([1]), limits: limits,
            changed: { value in states.withLock { $0.append(value) } },
        )
        #expect(await transport.requests.contains(.prepareForUpdate))
        return states.withLock { $0 }
    }
}

/// Speaks one protocol version, as every daemon does; the envelope is read as a daemon up to protocol 11 reads it.
private actor OlderProtocolTransport: XPCTransport {
    private let protocolVersion: Int
    private let build: Int
    private(set) var served: [Request] = []
    private(set) var preparationGrant: Data?

    init(protocolVersion: Int, build: Int) {
        self.protocolVersion = protocolVersion
        self.build = build
    }

    func connect(callbacks _: XPCClientCallbacks) {}
    func invalidate() {}

    func send(_ envelope: Data, secrets _: Data?) throws -> Data {
        let received = try WireCodec.decode(Envelope.self, from: envelope)
        guard received.protocolVersion == protocolVersion else { return try WireCodec.encode(Reply.error(.malformedMessage)) }
        served.append(received.body)
        switch received.body {
        case .hello:
            return try WireCodec.encode(Reply.hello(HelloReply(
                daemonVersion: "1", daemonBuild: build, protocolVersion: protocolVersion, minimumClientBuild: 1,
            )))
        case .prepareForUpdate:
            preparationGrant = received.authorization
            return try WireCodec.encode(Reply.ok)
        default: return try WireCodec.encode(Reply.error(.malformedMessage))
        }
    }
}

/// Behaves like `ServiceController`: every subscription starts with the current state.
private final class BootoutService: ServiceControlling, ServiceStatusReporting {
    enum Unregister: Sendable {
        case returns, returnsBeforeBootout, hang, hangAfterBootout, fail(ServiceError), failAfterBootout(ServiceError)
    }

    enum Register: Sendable {
        case enables, stay(ServiceState), fail(ServiceError), failFirst(Int, ServiceError)
    }

    private struct Storage {
        var current: ServiceState = .enabled
        var calls: [String] = []
        var registeredFrom: [ServiceState] = []
        var registerFailures = 0
        var observers: [UUID: AsyncStream<ServiceState>.Continuation] = [:]
        var parked: [CheckedContinuation<Void, Never>] = []
        /// These fakes are single use: once released, a call that parks later returns at once.
        var released = false
    }

    private let unregisterBehaviour: Unregister
    private let registerBehaviour: Register
    private let storage = Mutex(Storage())

    init(unregister: Unregister = .returns, register: Register = .enables) {
        unregisterBehaviour = unregister
        registerBehaviour = register
    }

    var calls: [String] {
        storage.withLock { $0.calls }
    }

    var currentStatus: ServiceState {
        storage.withLock { $0.current }
    }

    var lastRegisterFailure: SystemErrorIdentity? {
        nil
    }

    /// The status each register call saw.
    var registeredFrom: [ServiceState] {
        storage.withLock { $0.registeredFrom }
    }

    var state: AsyncStream<ServiceState> {
        let (stream, continuation) = AsyncStream<ServiceState>.makeStream()
        let id = UUID()
        let current = storage.withLock { storage in
            storage.observers[id] = continuation
            return storage.current
        }
        continuation.onTermination = { [weak self] _ in
            self?.storage.withLock { _ = $0.observers.removeValue(forKey: id) }
        }
        continuation.yield(current)
        return stream
    }

    func unregister() async throws(ServiceError) {
        storage.withLock { $0.calls.append("unregister") }
        switch unregisterBehaviour {
        case .returns:
            transition(to: .notRegistered)
        case .returnsBeforeBootout:
            // unregister returns while launchd still holds the job; the status changes later.
            return
        case .hang:
            await park()
        case .hangAfterBootout:
            // smd boots the daemon out, then skips the unregister callback.
            storage.withLock { $0.current = .notRegistered }
            await park()
        case let .fail(error):
            throw error
        case let .failAfterBootout(error):
            storage.withLock { $0.current = .notRegistered }
            throw error
        }
    }

    func register() async throws(ServiceError) {
        let failures = storage.withLock { storage in
            storage.calls.append("register")
            storage.registeredFrom.append(storage.current)
            return storage.registerFailures
        }
        switch registerBehaviour {
        case .enables: transition(to: .enabled)
        case let .stay(state): transition(to: state)
        case let .fail(error): throw error
        case let .failFirst(count, error) where failures < count:
            storage.withLock { $0.registerFailures += 1 }
            throw error
        case .failFirst: transition(to: .enabled)
        }
    }

    func openApproval() {}

    func transition(to next: ServiceState) {
        let observers = storage.withLock { storage in
            storage.current = next
            return Array(storage.observers.values)
        }
        for observer in observers {
            observer.yield(next)
        }
    }

    /// Resumes any unregister call that is waiting for its callback, and lets a later one through.
    func release() {
        let parked = storage.withLock { storage in
            defer { storage.parked = [] }
            storage.released = true
            return storage.parked
        }
        for continuation in parked {
            continuation.resume()
        }
    }

    private func park() async {
        await withCheckedContinuation { continuation in
            let released = storage.withLock { storage in
                if !storage.released {
                    storage.parked.append(continuation)
                }
                return storage.released
            }
            if released {
                continuation.resume()
            }
        }
    }
}

/// The system side of a real `ServiceController`: register throws an SMAppService-style NSError a set number of times.
private final class SystemServiceFake: Sendable {
    private struct Storage {
        var status: ServiceState = .enabled
        var registerCalls = 0
    }

    private let failures: Int
    private let storage = Mutex(Storage())

    init(failures: Int) {
        self.failures = failures
    }

    var registerCalls: Int {
        storage.withLock { $0.registerCalls }
    }

    var operations: ServiceController.Operations {
        ServiceController.Operations(
            register: { [self] in
                let call = storage.withLock { storage in
                    storage.registerCalls += 1
                    return storage.registerCalls
                }
                guard call > failures else {
                    throw NSError(domain: "SMAppServiceErrorDomain", code: 1)
                }
                storage.withLock { $0.status = .enabled }
            },
            unregister: { [self] in storage.withLock { $0.status = .notRegistered } },
            status: { [self] in storage.withLock { $0.status } },
            openApproval: {},
            plistExists: { false },
        )
    }
}
