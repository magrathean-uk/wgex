// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXUI

/// The first-connect self-test of a migrated tunnel (docs/design/migration.md 4.6): handshake (a provider message), a DNS
/// query and one small HTTPS request through the tunnel, within two minutes. A pass is recorded; a failure stops our tunnel and
/// tells the person why, what to check and, after a migration, how to switch WireGuard back on. The kill switch is never saved
/// before a pass.
internal extension AppModel {
    func runSelfTest(_ id: UUID, connectionStart: Date) async {
        guard backend != nil, let profile = profiles.first(where: { $0.id == id }) else { return }
        // A run that was cancelled may still be finishing; only the newest run owns the visible progress.
        watch.selfTestEpoch &+= 1
        let epoch = watch.selfTestEpoch
        watch.selfTestFailure = nil
        watch.selfTestProgress = IOSSelfTestProgress()
        watch.selfTestProfileID = id
        var plan = IOSSelfTestPlan(profile: profile, connectionStart: connectionStart)
        plan.budget = selfTestTiming.budget
        plan.retryInterval = selfTestTiming.retry
        let runner = IOSSelfTestRunner(
            plan: plan,
            tunnel: ProviderTunnelReader { [weak self] in await self?.selfTestReading(id) ?? .gone },
            probes: selfTestProbes, clock: ContinuousSelfTestClock(),
        )
        let result = await runner.run { [weak self] progress in await self?.noteSelfTest(progress, epoch: epoch) }
        // The verdict is carried out even if the caller was cancelled meanwhile: a failed test always stops the tunnel.
        await Task { await self.conclude(result, for: id, epoch: epoch) }.value
    }

    func dismissSelfTestFailure() { watch.selfTestFailure = nil }

    private func noteSelfTest(_ progress: IOSSelfTestProgress, epoch: Int) {
        guard epoch == watch.selfTestEpoch else { return }
        watch.selfTestProgress = progress
    }

    /// One reading through the provider message, for the tunnel under test only.
    private func selfTestReading(_ id: UUID) async -> IOSSelfTestReading {
        guard backend != nil, isTunnelOn(id) else { return .gone }
        guard let sample = try? await readStatistics() else { return isTunnelOn(id) ? .unreadable : .gone }
        guard isTunnelOn(id) else { return .gone }
        return .reading(IOSSelfTestSample(
            lastHandshake: sample.peers.compactMap(\.lastHandshake).max(), rxBytes: sample.peers.reduce(0) { $0 &+ $1.rxBytes },
        ))
    }

    private func conclude(_ result: IOSSelfTestResult, for id: UUID, epoch: Int) async {
        defer {
            if epoch == watch.selfTestEpoch {
                watch.selfTestProgress = nil
                watch.selfTestProfileID = nil
            }
        }
        switch IOSSelfTestVerdict(result) {
        case .recordPass:
            migration?.passedSelfTest(id)
            await savePreferences()
        case let .disconnectAndWarn(cause):
            // The person turned the tunnel off themselves: it is not a failed test, and nothing was judged.
            if cause == .tunnelDown, manualStopRequested { return }
            var disconnected = true
            if let backend, activeProfileID == id, isTunnelOn(id) {
                manualStopRequested = true
                do {
                    if let message = try await stopTunnel(id, using: backend) { report(message, about: id) }
                } catch { disconnected = false }
            }
            watch.selfTestFailure = IOSSelfTestFailureNotice(profileID: id, failure: cause, disconnected: disconnected)
        case .leaveForLater:
            break
        }
    }
}

/// Reads the tunnel through whatever the model hands it.
private nonisolated struct ProviderTunnelReader: IOSSelfTestTunnel {
    let read: @Sendable () async -> IOSSelfTestReading
    init(_ read: @escaping @Sendable () async -> IOSSelfTestReading) { self.read = read }
    func sample() async -> IOSSelfTestReading { await read() }
}

internal nonisolated struct ContinuousSelfTestClock: IOSSelfTestClock {
    private let origin = ContinuousClock.now
    internal var now: Duration { ContinuousClock.now - origin }
    internal func sleep(for duration: Duration) async throws { try await Task.sleep(for: duration) }
}
