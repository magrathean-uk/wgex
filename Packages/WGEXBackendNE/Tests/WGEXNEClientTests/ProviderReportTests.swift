// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXNEClient

/// What the provider says of its session reaches the published status, and only while that session runs.
@Suite(.timeLimit(.minutes(1)))
private struct ProviderReportTests {
    private let handshake = TunnelEvent(date: Date(timeIntervalSince1970: 40), kind: .handshakeCompleted, generation: .initial)

    private func answer(ignored: [String] = [], unresolved: [String] = []) -> TunnelStatus {
        var status = TunnelStatus.idle
        status.forceAllIgnoredExclusions = ignored
        status.unresolvedExclusions = unresolved
        status.record(handshake)
        return status
    }

    @Test
    func `exclusions the provider does not apply and its handshakes are published while the session runs and withdrawn after it`(
    ) async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [Profiles.record(profile, .connected)])
        await system.script(providerStatus: answer(ignored: ["192.0.2.0/24"], unresolved: ["gone.example.com"]))
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        let reported = try #require(await updates.until { $0.measuredAt != nil })
        #expect(reported.activeProfileID == profile.id && reported.protection == .protected)
        #expect(reported.forceAllIgnoredExclusions == ["192.0.2.0/24"])
        #expect(reported.unresolvedExclusions == ["gone.example.com"])
        // Oldest first: the handshake came before this client was made.
        #expect(reported.recentEvents.map(\.kind) == [.handshakeCompleted, .protectionChanged(.protected)])
        // The same answer again publishes nothing.
        await client.refreshProviderReport()
        await system.emit(profile.id, .disconnected)
        let idle = try #require(await updates.until { _ in true })
        #expect(idle.phase == .idle && idle.measuredAt == nil)
        #expect(idle.forceAllIgnoredExclusions.isEmpty && idle.unresolvedExclusions.isEmpty)
        #expect(idle.recentEvents.map(\.kind) == [.handshakeCompleted, .protectionChanged(.protected), .protectionChanged(.unprotected)])
        await client.shutdown()
    }

    @Test
    func `a tunnel whose provider does not answer is active with its exclusions not known`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [Profiles.record(profile, .connected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        let active = await updates.until { isActive($0, profile) }
        #expect(active?.measuredAt == nil)
        await client.refreshProviderReport()
        await system.emit(profile.id, .reasserting)
        #expect(await updates.until { _ in true }?.measuredAt == nil)
        await client.shutdown()
    }

    @Test
    func `a reload withdraws the earlier report and asks the provider again`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [Profiles.record(profile, .connected)])
        await system.script(providerStatus: answer())
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        #expect(await updates.until { $0.measuredAt != nil } != nil)
        await system.script(providerStatus: answer(unresolved: ["gone.example.com"]))
        var edited = profile
        edited.exclusions = try TunnelExclusions(entries: ["gone.example.com"])
        try await client.install(edited)
        #expect(await updates.until { _ in true }?.measuredAt == nil)
        #expect(await updates.until { $0.measuredAt != nil }?.unresolvedExclusions == ["gone.example.com"])
        #expect(await system.statusRequests.count >= 2)
        await client.shutdown()
    }

    @Test
    func `the events keep each change once, with the reason for a failure, and never more than the limit`() async throws {
        let profile = try GoldenFixture.profile()
        let system = ParitySystem(records: [Profiles.record(profile, .disconnected)])
        let client = NEManagerClient(system: system, platform: .iOS)
        var updates = Updates(client)
        await system.scriptDisconnectReason(.timedOut)
        await system.emit(profile.id, .connecting)
        await system.emit(profile.id, .connecting)
        await system.emit(profile.id, .disconnected)
        let failed = await updates.until { if case .failed = $0.phase { true } else { false } }
        #expect(failed?.recentEvents.map(\.kind) == [.phaseChanged, .protectionChanged(.unprotected), .failed(.timedOut)])
        await system.scriptDisconnectReason(nil)
        for _ in 0 ..< TunnelStatus.recentEventLimit {
            await system.emit(profile.id, .connected)
            await system.emit(profile.id, .reasserting)
        }
        await system.emit(profile.id, .disconnecting)
        let last = await updates.until { if case .stopping = $0.phase { true } else { false } }
        #expect(last?.recentEvents.count == TunnelStatus.recentEventLimit)
        await client.shutdown()
    }
}
