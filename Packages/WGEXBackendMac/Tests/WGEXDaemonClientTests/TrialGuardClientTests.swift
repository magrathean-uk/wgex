// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

/// M04-T37: the app's stops and disarms travel "unless a trial is armed"; the CLI's raw requests stay unconditional, so the
/// CLI and older clients keep today's behaviour.
private struct TrialGuardClientTests {
    @Test
    func `the app's guarded requests carry the trial condition and raw requests do not`() async throws {
        let (_, _, transport, client) = clientFixture()
        _ = try await client.connect()
        let id = UUID()
        try await client.stopCurrentUnlessCutoverArmed()
        try? await client.disarmOnDemandUnlessCutoverArmed(id)
        _ = try await client.request(.stopCurrent(reason: .userRequested))
        try? await client.disarmOnDemand(id)
        try? await client.quiesceForUnregister()
        let trial = UUID()
        try? await client.endCutoverTrial(trial)
        _ = try? await client.request(.abortCutover)
        let watched: Set<RequestKind> = [.stopCurrent, .disarmOnDemand, .quiesceForUnregister, .abortCutover]
        let sent = try await transport.envelopes.map { try Envelope.decode($0) }.filter { watched.contains($0.body.kind) }
        #expect(sent.map { "\($0.body.kind.rawValue)=\($0.unlessCutoverArmed.map(String.init) ?? "absent")" } == [
            "stopCurrent=true", "disarmOnDemand=true", "stopCurrent=absent", "disarmOnDemand=absent",
            "quiesceForUnregister=absent", "abortCutover=absent", "abortCutover=absent",
        ])
        #expect(sent.contains { $0.body == .quiesceForUnregister(seconds: 15) })
        // Fix round 1: End Trial names its trial; the CLI's raw abort names none.
        #expect(sent.filter { $0.body == .abortCutover }.map(\.onlyCutoverTrial) == [trial, nil])
        await client.disconnect()
    }

    /// M04-T37 fix round 1 (REV-M04-T37 Medium): connection setup's status read failed. Disconnect and Cancel still send
    /// the guarded stop, which the daemon can serve; it refuses the stop itself while a trial is armed.
    @Test
    func `a failed status read on reconnect never stops the guarded stop`() async throws {
        let (_, _, transport, client) = clientFixture()
        await transport.override(.error(.busy), for: .status)
        await #expect(throws: DaemonError.busy) { try await client.connect() }
        try await client.stopCurrentUnlessCutoverArmed()
        let stops = try await transport.envelopes.map { try Envelope.decode($0) }.filter { $0.body.kind == .stopCurrent }
        #expect(stops.map(\.unlessCutoverArmed) == [true])
        #expect(await transport.requests.filter { $0.kind == .status }.count == 1)
        await client.disconnect()
    }

    /// M04-T38 (REV-M04-T37b Medium): Disconnect arrives while an observing reconnect is in flight, and that reconnect's
    /// status read then fails. The guarded stop waits for it but never inherits the failure: it connects on its own, with
    /// no status read, and sends its guarded request.
    @Test
    func `a guarded stop never inherits a failed status read of a reconnect in flight`() async throws {
        let (_, _, recording, _) = clientFixture()
        let transport = HeldHelloTransport(recording)
        let client = DaemonClient(transport: transport, clientVersion: "1.0", clientBuild: 10, jitter: { 1 })
        await recording.override(.error(.busy), for: .status)
        let reconnect = Task { try await client.connect() }
        await transport.helloHeld()
        defer { Task { await transport.releaseHello() } } // Also on failure.
        let intent = await client.pendingIntent
        let stop = Task { try await client.stopCurrentUnlessCutoverArmed() }
        defer { stop.cancel() }
        // The stop has run up to its wait for the reconnect: nothing in between suspends.
        try await pollUntil("the stop is admitted") { await client.pendingIntent != intent }
        await transport.releaseHello()
        await #expect(throws: DaemonError.busy) { try await reconnect.value }
        try await stop.value
        let stops = try await recording.envelopes.map { try Envelope.decode($0) }.filter { $0.body.kind == .stopCurrent }
        #expect(stops.map(\.unlessCutoverArmed) == [true])
        #expect(await recording.requests.filter { $0.kind == .status }.count == 1)
        #expect(await recording.connectionAttempts == 2)
        await client.disconnect()
    }

    /// M04-T37 fix round 1 (REV-M04-T37 Medium): the lease is held only on the connection that was granted it, before it
    /// lapses, and is renewed there just before the unregister. A reconnect (a daemon restart) or expiry asks again.
    @Test
    func `the unregister lease is held only on its own connection and before it lapses`() async throws {
        let clock = AdvancingClock()
        let (_, _, transport, client) = clientFixture(clock: clock.clock)
        #expect(await client.holdsUnregisterLease() == false)
        _ = try await client.connect()
        try await client.quiesceForUnregister()
        #expect(await client.holdsUnregisterLease())
        let leases = try await transport.envelopes.map { try Envelope.decode($0) }.filter { $0.body.kind == .quiesceForUnregister }
        #expect(leases.count == 2)
        try await clock.clock.sleep(.seconds(15))
        #expect(await client.holdsUnregisterLease() == false)
        try await client.quiesceForUnregister()
        await transport.interrupt()
        _ = try await client.connect()
        #expect(await client.holdsUnregisterLease() == false)
        await client.disconnect()
    }

    @Test
    func `the unregister lease is never asked of a daemon this client is not connected to`() async {
        let (_, _, transport, client) = clientFixture()
        await #expect(throws: DaemonError.disconnected) { try await client.quiesceForUnregister() }
        #expect(await transport.connectionAttempts == 0)
    }
}

/// Holds the first `hello` until the test releases it, so a request can arrive while that connection attempt is in flight.
private actor HeldHelloTransport: XPCTransport {
    private let base: RecordingClientTransport
    private var holding = true
    private var held: CheckedContinuation<Void, Never>?
    private var waiter: CheckedContinuation<Void, Never>?

    init(_ base: RecordingClientTransport) {
        self.base = base
    }

    func connect(callbacks: XPCClientCallbacks) async throws {
        try await base.connect(callbacks: callbacks)
    }

    func send(_ envelope: Data, secrets: Data?) async throws -> Data {
        if holding, try Envelope.decode(envelope).body.kind == .hello {
            holding = false
            await withCheckedContinuation { continuation in
                held = continuation
                waiter?.resume()
                waiter = nil
            }
        }
        return try await base.send(envelope, secrets: secrets)
    }

    func invalidate() async {
        await base.invalidate()
    }

    func helloHeld() async {
        guard held == nil else { return }
        await withCheckedContinuation { waiter = $0 }
    }

    func releaseHello() {
        held?.resume()
        held = nil
    }
}
