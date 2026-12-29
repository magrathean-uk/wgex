// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

package enum AttemptEnd: Sendable { case interruption, disconnect }

/// Where an attempt is held, and what it gets once it is let go.
package enum HeldStep: Sendable { case connect, hello, subscribe, status }
package enum LateReply: Sendable { case answer, failure, refusal(DaemonError) }

/// #255: a connection attempt that was interrupted or cancelled can still get its answer, long after a newer attempt has
/// connected. It ends alone, and the newer connection keeps working.
@Suite(.timeLimit(.minutes(1)))
private struct ConnectionAttemptTests {
    /// Holds one step of the first attempt until the test lets it go. A cancellation does not end the wait, as with a reply that is
    /// already on its way. It also answers as a service of an older protocol version, and holds that one's `prepareForUpdate`.
    private actor HeldTransport: XPCTransport {
        private let inner = ScriptedStatusTransport()
        private var callbacks: XPCClientCallbacks?
        private var step: HeldStep?
        private var held: CheckedContinuation<LateReply, Never>?
        private var heldPreparation: CheckedContinuation<Void, Never>?
        private(set) var connects = 0
        private(set) var invalidations = 0
        /// Requests sent, in whatever protocol version.
        private(set) var sent = 0
        var isHeld: Bool { held != nil }
        var preparationHeld: Bool { heldPreparation != nil }

        init(holding step: HeldStep) { self.step = step }

        private func hold(_ reached: HeldStep) async throws -> Reply? {
            guard step == reached else { return nil }
            step = nil
            switch await withCheckedContinuation({ held = $0 }) {
            case .answer: return nil
            case .failure: throw DaemonError.busy
            case let .refusal(error): return .error(error)
            }
        }

        func connect(callbacks: XPCClientCallbacks) async throws {
            connects += 1
            self.callbacks = callbacks
            await inner.connect(callbacks: callbacks)
            _ = try await hold(.connect)
        }

        func send(_ envelope: Data, secrets: Data?) async throws -> Data {
            sent += 1
            let decoded = try WireCodec.decode(Envelope.self, from: envelope)
            guard decoded.protocolVersion == Envelope.currentProtocolVersion else { return try await answerAsOlder(decoded) }
            let reached: HeldStep? = switch decoded.body {
            case .hello: .hello
            case .subscribeEvents: .subscribe
            case .status: .status
            default: nil
            }
            if let reached, let late = try await hold(reached) { return try WireCodec.encode(late) }
            return try await inner.send(envelope, secrets: secrets)
        }

        private func answerAsOlder(_ envelope: Envelope) async throws -> Data {
            guard case .prepareForUpdate = envelope.body else {
                return try WireCodec.encode(Reply.hello(HelloReply(
                    daemonVersion: "0", daemonBuild: 9, protocolVersion: envelope.protocolVersion, minimumClientBuild: 1,
                )))
            }
            await withCheckedContinuation { heldPreparation = $0 }
            return try WireCodec.encode(Reply.ok)
        }

        func invalidate() async {
            invalidations += 1
            callbacks = nil
            await inner.invalidate()
        }

        func release(_ reply: LateReply) {
            held?.resume(returning: reply)
            held = nil
        }

        func releasePreparation() {
            heldPreparation?.resume()
            heldPreparation = nil
        }

        func interrupt() async {
            await callbacks?.invalidated()
        }

        /// False when no client listens any more.
        func emit(_ event: Event) async throws -> Bool {
            guard let callbacks else { return false }
            try await callbacks.event(WireCodec.encode(event))
            return true
        }
    }

    /// Its automatic reconnection never comes due: each test starts the next attempt itself.
    private func client(_ transport: HeldTransport) -> DaemonClient {
        DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10, clock: XPCClock(
            now: { XPCClock.continuousSeconds }, sleep: { _ in try await ContinuousClock().sleep(for: .seconds(3600)) },
        ))
    }

    /// Ends with the suite's time limit, which cancels the test.
    private func until(_ condition: () async -> Bool) async throws {
        while await !condition() {
            try Task.checkCancellation()
            await Task.yield()
        }
    }

    private func startHeld(_ client: DaemonClient, _ transport: HeldTransport) async throws -> Task<HelloReply, any Error> {
        let attempt = Task { try await client.connect() }
        try await until { await transport.isHeld }
        return attempt
    }

    private func end(_ how: AttemptEnd, _ client: DaemonClient, _ transport: HeldTransport) async {
        switch how {
        case .interruption: await transport.interrupt()
        case .disconnect: await client.disconnect()
        }
    }

    @Test(arguments: [AttemptEnd.interruption, .disconnect], [
        (HeldStep.connect, LateReply.answer), (.connect, .failure),
        (.hello, .answer), (.hello, .failure), (.hello, .refusal(.malformedMessage)),
        (.subscribe, .answer), (.subscribe, .failure), (.subscribe, .refusal(.recovering)),
        (.status, .answer), (.status, .failure),
    ])
    func `an attempt that ends late leaves the connection that replaced it alone`(
        how: AttemptEnd, late: (step: HeldStep, reply: LateReply),
    ) async throws {
        let transport = HeldTransport(holding: late.step)
        let client = client(transport)
        let old = try await startHeld(client, transport)
        await end(how, client, transport)
        let hello = try await client.connect()
        #expect(await transport.connects == 2)
        let invalidations = await transport.invalidations, sent = await transport.sent

        await transport.release(late.reply)
        await #expect(throws: (any Error).self) { _ = try await old.value }
        #expect(await transport.invalidations == invalidations)
        #expect(await transport.sent == sent, "the old attempt went on over the new connection")
        #expect(await client.currentConnectionState() == .connected(daemonBuild: hello.daemonBuild))
        // Requests use the same connection and no second subscription, and its events still arrive.
        #expect(try await client.connect() == hello)
        guard case .status = try await client.request(.status) else { Issue.record("expected a status"); return }
        #expect(await transport.connects == 2)
        #expect(await transport.sent == sent + 1)
        var names = await client.wifiNetworkRequests().makeAsyncIterator()
        try #require(await transport.emit(.wifiNetworkRequested(interfaceName: "en0")))
        #expect(await names.next() == "en0")
        await client.disconnect()
    }

    @Test
    func `an attempt that ends late does not close the hand-over's connection`() async throws {
        let transport = HeldTransport(holding: .status)
        let client = client(transport)
        let old = try await startHeld(client, transport)
        let preparation = Task { try await client.prepareOlderService(authorization: Data([1])) }
        try await until { await transport.preparationHeld }
        let invalidations = await transport.invalidations
        await transport.release(.failure)
        await #expect(throws: (any Error).self) { _ = try await old.value }
        #expect(await transport.invalidations == invalidations)
        await transport.releasePreparation()
        try await preparation.value
        await client.disconnect()
    }

    @Test
    func `a failed attempt that nothing replaced still closes its connection`() async throws {
        let transport = HeldTransport(holding: .status)
        let client = client(transport)
        let attempt = try await startHeld(client, transport)
        await transport.release(.failure)
        await #expect(throws: DaemonError.busy) { _ = try await attempt.value }
        #expect(await transport.invalidations == 1)
        #expect(await client.currentConnectionState() == .disconnected(lastError: DaemonConnectionFailure(DaemonError.busy)))
        _ = try await client.connect()
        #expect(await transport.connects == 2)
        await client.disconnect()
    }

    @Test(arguments: [AttemptEnd.interruption, .disconnect], [HeldStep.connect, .status])
    func `an ended attempt that nothing replaced leaves no connection open`(how: AttemptEnd, step: HeldStep) async throws {
        let transport = HeldTransport(holding: step)
        let client = client(transport)
        let attempt = try await startHeld(client, transport)
        await end(how, client, transport)
        await transport.release(.answer)
        await #expect(throws: (any Error).self) { _ = try await attempt.value }
        #expect(await transport.invalidations > 0)
        #expect(try await transport.emit(.subscriptionLost) == false)
        await client.disconnect()
    }
}
