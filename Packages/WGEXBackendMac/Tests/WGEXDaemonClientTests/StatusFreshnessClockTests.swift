// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

/// Issue #12: an expired protection claim is only renewed by a new verification, never by a heartbeat, a late reply or a
/// disconnect. Every check runs on injected time; nothing here sleeps.
private final class ManualTime: Sendable {
    private struct Waiter {
        let continuation: CheckedContinuation<Void, any Error>
        let wait: Duration
    }

    private struct State {
        var now: TimeInterval = 100
        var waiters: [UUID: Waiter] = [:]
    }

    private let state = Mutex(State())
    var now: TimeInterval { state.withLock { $0.now } }
    func set(_ value: TimeInterval) { state.withLock { $0.now = value } }
    var clock: XPCClock {
        XPCClock(now: { self.now }, sleep: { _ in })
    }

    /// The staleness pacing: parks until `tick()`. A cancelled wait releases itself and no other.
    var park: @Sendable (Duration) async throws -> Void {
        { duration in
            let id = UUID()
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    self.state.withLock { $0.waiters[id] = Waiter(continuation: continuation, wait: duration) }
                    if Task.isCancelled { self.cancel(id) }
                }
            } onCancel: { self.cancel(id) }
        }
    }

    private func cancel(_ id: UUID) {
        state.withLock { $0.waiters.removeValue(forKey: id) }?.continuation.resume(throwing: CancellationError())
    }

    /// Releases every parked staleness wait once.
    func tick() {
        let released = state.withLock { state in defer { state.waiters = [:] }; return Array(state.waiters.values) }
        for waiter in released { waiter.continuation.resume() }
    }

    var sleeping: Int { state.withLock { $0.waiters.count } }

    /// Exactly one wait is parked, and it is `seconds` long but for the client's own small margin.
    func waits(_ seconds: Double) -> Bool {
        let waits = state.withLock { $0.waiters.values.map(\.wait) }
        return waits.count == 1 && waits.allSatisfy { $0 > .seconds(seconds - 0.05) && $0 < .seconds(seconds + 0.05) }
    }
}

private func claim(sequence: UInt64, measured: TimeInterval, verified: TimeInterval) -> TunnelStatus {
    var status = TunnelStatus.idle
    status.phase = .active(.init(rawValue: 33)); status.protection = .protected
    status.policyEnforcing = true
    status.sequence = sequence
    status.measuredAt = Date(timeIntervalSince1970: 1000 + measured); status.measuredAtContinuous = measured
    status.verifiedAt = Date(timeIntervalSince1970: 1000 + verified); status.verifiedAtContinuous = verified
    return status
}

@Suite(.timeLimit(.minutes(1)))
private struct StatusFreshnessClockTests {
    /// A fresh stream starts at the latest publication, then follows later ones.
    private func next(_ client: DaemonClient, where match: @escaping @Sendable (TunnelStatus) -> Bool) async -> TunnelStatus? {
        await client.statusUpdates().first(where: match)
    }

    @Test
    func `the staleness clock follows the injected clock and a later heartbeat does not revive the expired claim`() async throws {
        let time = ManualTime()
        let transport = ScriptedStatusTransport(measuredAtContinuous: 100)
        let client = DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10, clock: time.clock)
        await client.useStalenessSleep(time.park)
        defer { Task { await client.disconnect() } } // Also on failure: it ends the parked wait.
        _ = try await client.connect()
        await transport.emit(.status(claim(sequence: 2, measured: 100, verified: 100)))
        try await pollUntil("the status is taken") { await client.sequenceFloor >= 2 }
        #expect(try #require(await next(client) { $0.protection == .protected }).protection == .protected)

        // 25 s later: no event arrived, only the clock moved. The tick must age the claim out.
        try await pollUntil("the client waits 15 s") { time.waits(15) }
        time.set(125)
        time.tick()
        let expired = try #require(await next(client) { $0.protection == .unknown })
        #expect(expired.phase == .active(.init(rawValue: 33)))
        #expect(expired.measuredAt == nil)

        // A fresh heartbeat with the old verification stays unknown and says verification, not reporting, expired.
        time.set(126)
        await transport.emit(.status(claim(sequence: 3, measured: 126, verified: 100)))
        try await pollUntil("the heartbeat is taken") { await client.sequenceFloor >= 3 }
        let heartbeat = try #require(await next(client) { $0.serviceResponding })
        #expect(heartbeat.protection == .unknown)
        #expect(heartbeat.verificationExpired)

        // Only a new verification restores the claim.
        time.set(127)
        await transport.emit(.status(claim(sequence: 4, measured: 127, verified: 127)))
        let renewed = try #require(await next(client) { $0.protection == .protected })
        #expect(!renewed.verificationExpired)
        await client.disconnect()
    }

    /// The app must not wake while a status is good: it waits once, until the moment that status expires, and again for each
    /// new one. Nothing is left to wait for once it has expired.
    @Test
    func `the client waits until the last status expires instead of looking every second`() async throws {
        let time = ManualTime()
        let transport = ScriptedStatusTransport(measuredAtContinuous: 100)
        let client = DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10, clock: time.clock)
        await client.useStalenessSleep(time.park)
        defer { Task { await client.disconnect() } } // Also on failure: it ends the parked wait.
        _ = try await client.connect()
        try await pollUntil("the client waits 15 s") { time.waits(15) } // a report counts for 15 s

        // The verification of this claim is 10 s old, so it runs out after 10 s more, before the report does.
        time.set(110)
        await transport.emit(.status(claim(sequence: 2, measured: 110, verified: 100)))
        try await pollUntil("the client waits 10 s") { time.waits(10) }

        // After the last limit has passed the task ends; nothing waits until a status arrives.
        time.set(140)
        time.tick()
        _ = try #require(await next(client) { $0.protection == .unknown })
        for _ in 0 ..< 200 { await Task.yield() }
        #expect(time.sleeping == 0)
        await client.disconnect()
    }

    @Test
    func `a reply that arrives after disconnect cannot publish a fresh claim`() async throws {
        let time = ManualTime()
        let transport = ScriptedStatusTransport(measuredAtContinuous: 100)
        let client = DaemonClient(transport: transport, clientVersion: "1", clientBuild: 10, clock: time.clock)
        _ = try await client.connect()
        await client.disconnect()
        await client.acceptStatus(claim(sequence: 9, measured: 100, verified: 100))
        var updates = client.statusUpdates().makeAsyncIterator()
        let current = try #require(await updates.next())
        #expect(current.protection == .unknown)
        #expect(!current.serviceResponding)
        #expect(await client.sequenceFloor < 9)
    }
}
