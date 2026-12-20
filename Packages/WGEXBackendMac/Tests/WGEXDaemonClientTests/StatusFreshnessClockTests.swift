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
    private let state = Mutex<(now: TimeInterval, waiters: [CheckedContinuation<Void, any Error>])>((100, []))
    var now: TimeInterval { state.withLock { $0.now } }
    func set(_ value: TimeInterval) { state.withLock { $0.now = value } }
    var clock: XPCClock {
        XPCClock(now: { self.now }, sleep: { _ in })
    }

    /// The staleness pacing: parks until `tick()`.
    var park: @Sendable (Duration) async throws -> Void {
        { _ in
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    if Task.isCancelled { continuation.resume(throwing: CancellationError()); return }
                    self.state.withLock { $0.waiters.append(continuation) }
                }
            } onCancel: {
                // Release every parked waiter with a cancellation so a cancelled staleness task does not stay parked.
                let released = self.state.withLock { state in defer { state.waiters = [] }; return state.waiters }
                for waiter in released { waiter.resume(throwing: CancellationError()) }
            }
        }
    }

    /// Releases every parked one-second staleness sleep once.
    func tick() {
        let released = state.withLock { state in defer { state.waiters = [] }; return state.waiters }
        for waiter in released { waiter.resume() }
    }

    var sleeping: Int { state.withLock { $0.waiters.count } }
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
        _ = try await client.connect()
        await transport.emit(.status(claim(sequence: 2, measured: 100, verified: 100)))
        while await client.sequenceFloor < 2 { await Task.yield() }
        #expect(try #require(await next(client) { $0.protection == .protected }).protection == .protected)

        // 25 s later: no event arrived, only the clock moved. The tick must age the claim out.
        time.set(125)
        while time.sleeping == 0 { await Task.yield() }
        time.tick()
        let expired = try #require(await next(client) { $0.protection == .unknown })
        #expect(expired.phase == .active(.init(rawValue: 33)))
        #expect(expired.measuredAt == nil)

        // A fresh heartbeat with the old verification stays unknown and says verification, not reporting, expired.
        time.set(126)
        await transport.emit(.status(claim(sequence: 3, measured: 126, verified: 100)))
        while await client.sequenceFloor < 3 { await Task.yield() }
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
