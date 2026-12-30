// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

@Suite(.timeLimit(.minutes(1)))
private struct SelfTestClientTests {
    private let result = SelfTestResult(
        handshake: .passed, dns: .notApplicable(.noDNS), traffic: .notApplicable(.noDNS), fallback: .passed, elapsedSeconds: 7,
        disconnected: false,
    )

    private let trial = UUID()
    private let started = Generation(rawValue: 7)

    @Test
    func `the request names its trial and generation and returns the typed result`() async throws {
        let (_, _, transport, client) = clientFixture()
        _ = try await client.connect()
        await transport.override(.selfTestResult(result), for: .runSelfTest)
        #expect(try await client.runSelfTest(trial: trial, generation: started) == result)
        #expect(try await client.runSelfTest(trial: trial, generation: started, deadlineSeconds: 30) == result)
        let sent = try await transport.envelopes.map { try Envelope.decode($0) }.filter { $0.body.kind == .runSelfTest }
        #expect(sent.map(\.body) == [.runSelfTest(deadlineSeconds: 120), .runSelfTest(deadlineSeconds: 30)])
        // Both bindings travel in the envelope: a request without them is refused by the daemon.
        #expect(sent.allSatisfy { $0.onlyCutoverTrial == trial && $0.expectedGeneration == started })
        await client.disconnect()
    }

    @Test
    func `a reply of the wrong shape is a malformed message and a refusal passes through`() async throws {
        let (_, _, transport, client) = clientFixture()
        _ = try await client.connect()
        await transport.override(.ok, for: .runSelfTest)
        await #expect(throws: DaemonError.malformedMessage) { try await client.runSelfTest(trial: trial, generation: started) }
        await transport.override(.error(.cutoverTrialChanged), for: .runSelfTest)
        await #expect(throws: DaemonError.cutoverTrialChanged) { try await client.runSelfTest(trial: trial, generation: started) }
        await client.disconnect()
    }

    @Test
    func `an older protocol daemon is refused at the hello, so the request is never sent to it`() async {
        let (_, _, transport, _) = clientFixture()
        await transport.override(.hello(.init(
            daemonVersion: "1", daemonBuild: 10, protocolVersion: ProtocolCompatibility.selfTestProtocolVersion - 1,
            minimumClientBuild: 1,
        )))
        let client = DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10)
        await #expect(throws: DaemonError.unsupportedProtocolVersion(ProtocolCompatibility.selfTestProtocolVersion - 1)) {
            try await client.connect()
        }
        await #expect(throws: (any Error).self) { try await client.runSelfTest(trial: trial, generation: started) }
        #expect(await transport.requests.allSatisfy { $0.kind != .runSelfTest })
        await client.disconnect()
    }

    @Test
    func `the current protocol includes the self-test`() {
        #expect(Envelope.currentProtocolVersion >= ProtocolCompatibility.selfTestProtocolVersion)
    }

    @Test
    func `the request's wait covers its own budget plus the stop a failure performs`() {
        #expect(RequestDeadline.duration(for: .runSelfTest(deadlineSeconds: 120)) == .seconds(155))
        #expect(RequestDeadline.duration(for: .runSelfTest(deadlineSeconds: 5000)) == .seconds(335))
        #expect(RequestDeadline.duration(for: .runSelfTest(deadlineSeconds: 0)) == .seconds(45))
    }

    // MARK: - First connect with self-test

    private func armedStatus() -> TunnelStatus {
        var status = TunnelStatus.idle
        status.cutover = .armed(deadline: Date(timeIntervalSinceNow: 600)); status.cutoverTrialID = trial
        status.phase = .active(started)
        return status
    }

    private func flow(_ test: SelfTestResult?, failing error: DaemonError? = nil) async -> (RecordingClientTransport, DaemonClient) {
        let (_, _, transport, client) = clientFixture()
        await transport.override(.started(started), for: .startCutover)
        await transport.override(.status(armedStatus()), for: .status)
        await transport.override(test.map(Reply.selfTestResult) ?? .error(error ?? .disconnected), for: .runSelfTest)
        await transport.override(.ok, for: .confirmCutover)
        await transport.override(.ok, for: .abortCutover)
        return (transport, client)
    }

    private func sent(_ transport: RecordingClientTransport) async throws -> [Envelope] {
        try await transport.envelopes.map { try Envelope.decode($0) }
    }

    @Test
    func `a first connect starts a trial, tests that trial and tunnel, and confirms the trial on a pass`() async throws {
        let (transport, client) = await flow(result)
        let outcome = try await client.firstConnectWithSelfTest(UUID(), deadlineSeconds: 90)
        #expect(outcome == .confirmed(result))
        let envelopes = try await sent(transport)
        let kinds = envelopes.map(\.body.kind)
            .filter { [.startCutover, .status, .runSelfTest, .confirmCutover, .abortCutover].contains($0) }
        #expect(kinds.suffix(4) == [.startCutover, .status, .runSelfTest, .confirmCutover])
        let test = try #require(envelopes.first { $0.body.kind == .runSelfTest })
        #expect(test.onlyCutoverTrial == trial && test.expectedGeneration == started && test.body == .runSelfTest(deadlineSeconds: 90))
        // The trial's window covers the test plus a minute to confirm.
        #expect(envelopes.contains { if case .startCutover(_, 150, _) = $0.body { true } else { false } })
        // The confirm names the trial that was tested, so another one armed meanwhile is never confirmed.
        #expect(envelopes.last { $0.body.kind == .confirmCutover }?.onlyCutoverTrial == trial)
        #expect(!envelopes.contains { $0.body.kind == .abortCutover })
        await client.disconnect()
    }

    @Test
    func `a failed test is returned as is: nothing is confirmed and the client adds no abort of its own`() async throws {
        var failed = result
        failed.handshake = .failed(.noHandshake); failed.disconnected = true
        let (transport, client) = await flow(failed)
        #expect(try await client.firstConnectWithSelfTest(UUID()) == .failed(failed))
        let kinds = try await sent(transport).map(\.body.kind)
        #expect(!kinds.contains(.confirmCutover) && !kinds.contains(.abortCutover))
        await client.disconnect()
    }

    @Test
    func `a request that could not complete ends its own trial by name and passes the error on`() async throws {
        let (transport, client) = await flow(nil, failing: .disconnected)
        await #expect(throws: DaemonError.disconnected) { try await client.firstConnectWithSelfTest(UUID()) }
        let abort = try #require(try await sent(transport).last { $0.body.kind == .abortCutover })
        #expect(abort.onlyCutoverTrial == trial)
        #expect(try await !sent(transport).contains { $0.body.kind == .confirmCutover })
        await client.disconnect()
    }

    @Test
    func `a status that shows no armed trial is refused and nothing is tested`() async throws {
        let (transport, client) = await flow(result)
        await transport.override(.status(.idle), for: .status)
        await #expect(throws: DaemonError.cutoverTrialChanged) { try await client.firstConnectWithSelfTest(UUID()) }
        // Nothing is tested, and nothing unbound is aborted: an abort here could revert a trial another client just confirmed.
        let kinds = try await sent(transport).map(\.body.kind)
        #expect(!kinds.contains(.runSelfTest) && !kinds.contains(.abortCutover))
        await client.disconnect()
    }

    @Test
    func `another client's armed trial is never tested or ended: the status must show this start's generation`() async throws {
        let (transport, client) = await flow(result)
        var other = armedStatus()
        other.phase = .active(Generation(rawValue: started.rawValue + 1)); other.cutoverTrialID = UUID()
        await transport.override(.status(other), for: .status)
        await #expect(throws: DaemonError.cutoverTrialChanged) { try await client.firstConnectWithSelfTest(UUID()) }
        let kinds = try await sent(transport).map(\.body.kind)
        #expect(!kinds.contains(.runSelfTest) && !kinds.contains(.abortCutover) && !kinds.contains(.confirmCutover))
        await client.disconnect()
    }

    // MARK: - A pass counts only once the confirm succeeded

    @Test
    func `a confirm refused as busy at the pass is retried while the trial is armed, and only then is it a pass`() async throws {
        let (transport, client) = await flow(result)
        await client.useConfirmRetry(pause: .milliseconds(5), window: .seconds(30))
        await transport.queue([.error(.busy), .error(.busy)], for: .confirmCutover)
        #expect(try await client.firstConnectWithSelfTest(UUID()) == .confirmed(result))
        let kinds = try await sent(transport).map(\.body.kind)
        #expect(kinds.filter { $0 == .confirmCutover }.count == 3)
        #expect(!kinds.contains(.abortCutover))
        await client.disconnect()
    }

    @Test
    func `a confirm that stays busy is no pass: the trial is ended by id and the flow could not run`() async throws {
        let (transport, client) = await flow(result)
        // No window at all, so that how long the first confirm takes cannot change how many are sent.
        await client.useConfirmRetry(pause: .milliseconds(5), window: .zero)
        await transport.override(.error(.busy), for: .confirmCutover)
        await #expect(throws: DaemonError.busy) { try await client.firstConnectWithSelfTest(UUID()) }
        let envelopes = try await sent(transport)
        #expect(envelopes.filter { $0.body.kind == .confirmCutover }.count == 1)
        let abort = try #require(envelopes.last { $0.body.kind == .abortCutover })
        #expect(abort.onlyCutoverTrial == trial && envelopes.last?.body.kind == .abortCutover)
        await client.disconnect()
    }

    @Test
    func `a busy confirm is not retried once the trial is no longer armed`() async throws {
        let (transport, client) = await flow(result)
        await client.useConfirmRetry(pause: .milliseconds(5), window: .seconds(30))
        await transport.override(.error(.busy), for: .confirmCutover)
        // Connecting and the flow read an armed status; the read before the retry shows the trial gone (its deadline, say).
        await transport.queue([.status(armedStatus()), .status(armedStatus()), .status(.idle)], for: .status)
        await #expect(throws: DaemonError.busy) { try await client.firstConnectWithSelfTest(UUID()) }
        #expect(try await sent(transport).filter { $0.body.kind == .confirmCutover }.count == 1)
        await client.disconnect()
    }

    @Test
    func `any other confirm refusal also ends this trial by id`() async throws {
        let (transport, client) = await flow(result)
        await transport.override(.error(.tunnel(.timedOut)), for: .confirmCutover)
        await #expect(throws: DaemonError.tunnel(.timedOut)) { try await client.firstConnectWithSelfTest(UUID()) }
        let abort = try #require(try await sent(transport).last { $0.body.kind == .abortCutover })
        #expect(abort.onlyCutoverTrial == trial)
        await client.disconnect()
    }

    // MARK: - A failure that disconnected nothing

    @Test
    func `a failed test whose rollback did not happen ends this trial by id`() async throws {
        var failed = result
        failed.handshake = .failed(.noHandshake); failed.disconnected = false
        let (transport, client) = await flow(failed)
        #expect(try await client.firstConnectWithSelfTest(UUID()) == .failed(failed))
        let envelopes = try await sent(transport)
        let abort = try #require(envelopes.last { $0.body.kind == .abortCutover })
        #expect(abort.onlyCutoverTrial == trial)
        #expect(!envelopes.contains { $0.body.kind == .confirmCutover })
        await client.disconnect()
    }

    // MARK: - A trial the daemon does not arm

    @Test
    func `a trial the daemon refuses to arm tests nothing and starts the tunnel the ordinary way`() async throws {
        let (transport, client) = await flow(result)
        await transport.override(.error(.busy), for: .startCutover)
        await transport.override(.started(started), for: .startIntent)
        let id = UUID()
        #expect(try await client.firstConnectWithSelfTest(id) == .notArmed)
        let envelopes = try await sent(transport)
        #expect(envelopes.last?.body == .startIntent(profileID: id, transport: nil, hasSecrets: false))
        let kinds = envelopes.map(\.body.kind)
        #expect(!kinds.contains(.runSelfTest) && !kinds.contains(.confirmCutover) && !kinds.contains(.abortCutover))
        await client.disconnect()
    }

    // MARK: - Cancel Test

    @Test
    func `a cancelled flow still ends its own trial, though a cancelled task sends nothing`() async throws {
        let (recording, _) = await flow(result)
        let transport = CancellableTransport(recording)
        let client = DaemonClient(transport: transport, clientVersion: "1.0", clientBuild: 10, jitter: { 1 })
        let running = Task { try await client.firstConnectWithSelfTest(UUID()) }
        defer { running.cancel() }
        try await pollUntil("the self-test request is sent") { await transport.testing }
        running.cancel()
        await #expect(throws: CancellationError.self) { try await running.value }
        let abort = try #require(try await sent(recording).last { $0.body.kind == .abortCutover })
        #expect(abort.onlyCutoverTrial == trial)
        await client.disconnect()
    }

    @Test(arguments: [true, false])
    func `ending a cancelled test stops the tunnel when its trial was confirmed meanwhile or is not armed yet`(_ armed: Bool) async throws {
        let (transport, client) = await flow(result)
        await transport.override(.ok, for: .stop)
        await transport.override(.error(.cutoverTrialChanged), for: .abortCutover)
        if !armed { await transport.override(.status(.idle), for: .status) }
        let id = UUID()
        await client.endFirstConnect(id)
        let envelopes = try await sent(transport)
        #expect(envelopes.last?.body == .stop(profileID: id, reason: .userRequested))
        #expect(envelopes.filter { $0.body.kind == .abortCutover }.map(\.onlyCutoverTrial) == (armed ? [trial] : []))
        await client.disconnect()
    }

    @Test
    func `ending a cancelled test ends its armed trial by id and leaves another tunnel's trial alone`() async throws {
        let (transport, client) = await flow(result)
        await transport.override(.ok, for: .stop)
        await client.endFirstConnect(UUID())
        #expect(try await sent(transport).last?.onlyCutoverTrial == trial)
        #expect(try await !sent(transport).contains { $0.body.kind == .stop })
        var other = armedStatus()
        other.activeProfileID = UUID()
        await transport.override(.status(other), for: .status)
        await client.endFirstConnect(UUID())
        #expect(try await sent(transport).filter { $0.body.kind == .abortCutover }.count == 1)
        await client.disconnect()
    }
}

/// Sends nothing for a cancelled task, as the XPC transport does, and holds the self-test until its task is cancelled.
private actor CancellableTransport: XPCTransport {
    private let base: RecordingClientTransport
    private(set) var testing = false

    init(_ base: RecordingClientTransport) {
        self.base = base
    }

    func connect(callbacks: XPCClientCallbacks) async throws {
        try await base.connect(callbacks: callbacks)
    }

    func send(_ envelope: Data, secrets: Data?) async throws -> Data {
        try Task.checkCancellation()
        let reply = try await base.send(envelope, secrets: secrets)
        if try Envelope.decode(envelope).body.kind == .runSelfTest {
            testing = true
            try await Task.sleep(for: .seconds(50))
        }
        return reply
    }

    func invalidate() async {
        await base.invalidate()
    }
}
