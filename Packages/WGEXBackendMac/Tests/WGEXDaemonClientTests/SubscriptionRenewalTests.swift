// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

/// #251: the service ends a subscription whose events were not taken in time, and another client can have the place before this
/// one asks again. The connection stays up, so the client has to keep asking by itself.
@Suite(.timeLimit(.minutes(1)))
private struct SubscriptionRenewalTests {
    /// Refuses the next subscriptions with the given errors and delivers events only to a subscribed client.
    private actor RefusingTransport: XPCTransport {
        private let inner = ScriptedStatusTransport()
        private var callbacks: XPCClientCallbacks?
        private var refusals: [DaemonError] = []
        private(set) var subscribed = false
        private(set) var renewals = 0
        private(set) var statusReads = 0

        func refuse(_ errors: [DaemonError]) { refusals = errors }

        func connect(callbacks: XPCClientCallbacks) async {
            self.callbacks = callbacks
            await inner.connect(callbacks: callbacks)
        }

        func send(_ envelope: Data, secrets: Data?) async throws -> Data {
            switch try Envelope.decode(envelope).body {
            case .subscribeEvents:
                renewals += 1
                if !refusals.isEmpty { return try WireCodec.encode(Reply.error(refusals.removeFirst())) }
                subscribed = true
            case .status: statusReads += 1
            default: break
            }
            return try await inner.send(envelope, secrets: secrets)
        }

        func invalidate() async {
            callbacks = nil; subscribed = false
            await inner.invalidate()
        }

        func interrupt() async {
            subscribed = false
            await callbacks?.invalidated()
        }

        /// The service drops the subscription and says so once.
        func loseSubscription() async throws {
            subscribed = false; renewals = 0; statusReads = 0
            try await callbacks?.event(WireCodec.encode(Event.subscriptionLost))
        }

        func emit(_ event: Event) async throws {
            guard subscribed else { return }
            try await callbacks?.event(WireCodec.encode(event))
        }
    }

    /// Waits end only when the test says so, or when their task is cancelled.
    private final class Waits: Sendable {
        private let state = Mutex<(asked: [Duration], held: [UUID: CheckedContinuation<Void, Never>])>(([], [:]))
        var asked: [Duration] { state.withLock(\.asked) }
        var pending: Int { state.withLock(\.held.count) }

        func sleep(_ duration: Duration) async throws {
            let id = UUID()
            await withTaskCancellationHandler {
                await withCheckedContinuation { continuation in
                    state.withLock { $0.asked.append(duration); $0.held[id] = continuation }
                    if Task.isCancelled { release(id) }
                }
            } onCancel: { release(id) }
            try Task.checkCancellation()
        }

        private func release(_ id: UUID) {
            state.withLock { $0.held.removeValue(forKey: id) }?.resume()
        }

        func releaseAll() {
            for id in state.withLock({ Array($0.held.keys) }) { release(id) }
        }
    }

    private func connected(_ transport: RefusingTransport, _ waits: Waits) async throws -> DaemonClient {
        let client = DaemonClient(
            transport: transport, clientVersion: "1", clientBuild: 10,
            clock: XPCClock(now: { XPCClock.continuousSeconds }, sleep: { try await waits.sleep($0) }), jitter: { 1 },
        )
        _ = try await client.connect()
        return client
    }

    /// Ends with the suite's time limit, which cancels the test.
    private func until(_ condition: () async -> Bool) async throws {
        while await !condition() {
            try Task.checkCancellation()
            await Task.yield()
        }
    }

    @Test(arguments: [DaemonError.subscriptionLimit, .busy, .rateLimited])
    func `a refused renewal is asked again and events arrive without a request`(refusal: DaemonError) async throws {
        let transport = RefusingTransport(), waits = Waits()
        let client = try await connected(transport, waits)
        await transport.refuse([refusal, refusal])
        try await transport.loseSubscription()
        try await until { waits.pending == 1 }
        #expect(await transport.statusReads == 0)
        waits.releaseAll()
        try await until { waits.asked.count == 2 && waits.pending == 1 }
        #expect(waits.asked == [.seconds(1), .seconds(2)])
        waits.releaseAll()
        try await until { await transport.statusReads == 1 }
        #expect(await transport.renewals == 3)
        #expect(await transport.subscribed)
        var names = await client.wifiNetworkRequests().makeAsyncIterator()
        try await transport.emit(.wifiNetworkRequested(interfaceName: "en0"))
        #expect(await names.next() == "en0")
        #expect(await transport.statusReads == 1)
        #expect(await transport.renewals == 3)
        await client.disconnect()
    }

    @Test
    func `requests made during the wait add no renewal and still work`() async throws {
        let transport = RefusingTransport(), waits = Waits()
        let client = try await connected(transport, waits)
        await transport.refuse([.subscriptionLimit])
        try await transport.loseSubscription()
        try await until { waits.pending == 1 }
        for _ in 0 ..< 3 { try await client.refreshStatus() }
        #expect(await transport.renewals == 1)
        #expect(waits.pending == 1)
        waits.releaseAll()
        try await until { await transport.subscribed }
        try await until { await transport.statusReads == 4 }
        #expect(await transport.renewals == 2)
        await client.disconnect()
    }

    @Test
    func `a renewal that succeeds at once waits for nothing and reads the status once`() async throws {
        let transport = RefusingTransport(), waits = Waits()
        let client = try await connected(transport, waits)
        try await transport.loseSubscription()
        try await until { await transport.statusReads == 1 }
        #expect(await transport.renewals == 1)
        #expect(await transport.subscribed)
        #expect(waits.asked.isEmpty)
        await client.disconnect()
    }

    @Test(arguments: [false, true])
    func `a connection that ends takes its renewal with it`(interrupted: Bool) async throws {
        let transport = RefusingTransport(), waits = Waits()
        let client = try await connected(transport, waits)
        await transport.refuse([.subscriptionLimit])
        try await transport.loseSubscription()
        try await until { waits.pending == 1 }
        if interrupted {
            await client.setSurfaceVisible(false) // No reconnection, which would have a wait of its own.
            await transport.interrupt()
        } else {
            await client.disconnect()
        }
        try await until { waits.pending == 0 }
        for _ in 0 ..< 200 { await Task.yield() }
        #expect(await transport.renewals == 1)
        #expect(waits.asked.count == 1)
        await client.disconnect()
    }

    @Test
    func `a refusal that cannot pass is not asked again`() async throws {
        let transport = RefusingTransport(), waits = Waits()
        let client = try await connected(transport, waits)
        await transport.refuse([.handshakeRequired])
        try await transport.loseSubscription()
        try await until { await transport.renewals == 1 }
        for _ in 0 ..< 200 { await Task.yield() }
        #expect(await transport.renewals == 1)
        #expect(await transport.statusReads == 0)
        #expect(waits.asked.isEmpty)
        await client.disconnect()
    }
}
