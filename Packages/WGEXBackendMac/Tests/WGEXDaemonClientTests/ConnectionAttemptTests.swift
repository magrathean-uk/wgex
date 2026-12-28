// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

package enum AttemptEnd: Sendable { case interruption, disconnect }

/// #255: a connection attempt that was interrupted or cancelled can still get its answer, long after a newer attempt has
/// connected. It ends alone, and the newer connection keeps working.
@Suite(.timeLimit(.minutes(1)))
private struct ConnectionAttemptTests {
    /// Holds the first status read until the test answers or fails it. A cancellation does not end the wait, as with a reply
    /// that is already on its way.
    private actor HeldReadTransport: XPCTransport {
        private let inner = ScriptedStatusTransport()
        private var callbacks: XPCClientCallbacks?
        private var holds = true
        private var held: CheckedContinuation<Bool, Never>?
        private(set) var connects = 0
        private(set) var invalidations = 0
        var isHeld: Bool { held != nil }

        func connect(callbacks: XPCClientCallbacks) async {
            connects += 1
            self.callbacks = callbacks
            await inner.connect(callbacks: callbacks)
        }

        func send(_ envelope: Data, secrets: Data?) async throws -> Data {
            if holds, try Envelope.decode(envelope).body == .status {
                holds = false
                guard await withCheckedContinuation({ held = $0 }) else { throw DaemonError.busy }
            }
            return try await inner.send(envelope, secrets: secrets)
        }

        func invalidate() async {
            invalidations += 1
            callbacks = nil
            await inner.invalidate()
        }

        func release(answering: Bool) {
            held?.resume(returning: answering)
            held = nil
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
    private func client(_ transport: HeldReadTransport) -> DaemonClient {
        DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10, clock: XPCClock(
            now: { XPCClock.continuousSeconds }, sleep: { _ in try await ContinuousClock().sleep(for: .seconds(3600)) },
        ))
    }

    private func startHeld(_ client: DaemonClient, _ transport: HeldReadTransport) async throws -> Task<HelloReply, any Error> {
        let attempt = Task { try await client.connect() }
        while await !transport.isHeld {
            try Task.checkCancellation() // The suite's time limit cancels the test.
            await Task.yield()
        }
        return attempt
    }

    private func end(_ how: AttemptEnd, _ client: DaemonClient, _ transport: HeldReadTransport) async {
        switch how {
        case .interruption: await transport.interrupt()
        case .disconnect: await client.disconnect()
        }
    }

    @Test(arguments: [AttemptEnd.interruption, .disconnect], [false, true])
    func `an attempt that ends late leaves the connection that replaced it alone`(how: AttemptEnd, answered: Bool) async throws {
        let transport = HeldReadTransport()
        let client = client(transport)
        let old = try await startHeld(client, transport)
        await end(how, client, transport)
        let hello = try await client.connect()
        #expect(await transport.connects == 2)
        let invalidations = await transport.invalidations

        await transport.release(answering: answered)
        await #expect(throws: (any Error).self) { _ = try await old.value }
        #expect(await transport.invalidations == invalidations)
        #expect(await client.currentConnectionState() == .connected(daemonBuild: hello.daemonBuild))
        // Requests use the same connection, and its events still arrive.
        #expect(try await client.connect() == hello)
        guard case .status = try await client.request(.status) else { Issue.record("expected a status"); return }
        #expect(await transport.connects == 2)
        var names = await client.wifiNetworkRequests().makeAsyncIterator()
        try #require(await transport.emit(.wifiNetworkRequested(interfaceName: "en0")))
        #expect(await names.next() == "en0")
        await client.disconnect()
    }

    @Test
    func `a failed attempt that nothing replaced still closes its connection`() async throws {
        let transport = HeldReadTransport()
        let client = client(transport)
        let attempt = try await startHeld(client, transport)
        await transport.release(answering: false)
        await #expect(throws: DaemonError.busy) { _ = try await attempt.value }
        #expect(await transport.invalidations == 1)
        #expect(await client.currentConnectionState() == .disconnected(lastError: DaemonConnectionFailure(DaemonError.busy)))
        _ = try await client.connect()
        #expect(await transport.connects == 2)
        await client.disconnect()
    }

    @Test(arguments: [AttemptEnd.interruption, .disconnect])
    func `an ended attempt that nothing replaced leaves no connection open`(how: AttemptEnd) async throws {
        let transport = HeldReadTransport()
        let client = client(transport)
        let attempt = try await startHeld(client, transport)
        await end(how, client, transport)
        await transport.release(answering: true)
        await #expect(throws: (any Error).self) { _ = try await attempt.value }
        #expect(await transport.invalidations > 0)
        #expect(try await transport.emit(.subscriptionLost) == false)
        await client.disconnect()
    }
}
