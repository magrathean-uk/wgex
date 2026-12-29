// SPDX-License-Identifier: MIT

import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXEngineInterface
import WGEXNEProvider

package final class TestClock: ProviderClock {
    private struct Sleeper {
        let id: UUID
        let deadline: TimeInterval
        let continuation: CheckedContinuation<Void, any Error>
    }

    private struct State {
        var now: TimeInterval = 0
        var sleepers: [Sleeper] = []
        var holdsWakes = false
        var held: [Sleeper] = []
    }

    private let state = Mutex(State())
    package var continuousNow: TimeInterval {
        state.withLock { $0.now }
    }

    package var wallNow: Date {
        Date(timeIntervalSince1970: 1_000_000 + continuousNow)
    }

    package var sleeperCount: Int {
        state.withLock { $0.sleepers.count }
    }

    package func sleep(until deadline: TimeInterval) async throws {
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                // Decided under the lock, resumed outside it, as HostClock does (consistency). The deadlock this rule prevents is
                // on the advance path, which resumes a task that is already awaiting: that resume needs the task's status-record
                // lock, a cancel holds it while its handler wants this lock. Here the continuation is resumed before its task
                // awaits it, which needs no such lock; the rule is kept, not required, on this path (M1-31 VERIFY INFO 3).
                let outcome = state.withLock { state -> Result<Void, CancellationError>? in
                    if Task.isCancelled {
                        return .failure(CancellationError())
                    } else if deadline <= state.now {
                        return .success(())
                    }
                    state.sleepers.append(Sleeper(id: id, deadline: deadline, continuation: continuation))
                    return nil
                }
                switch outcome {
                case .failure: continuation.resume(throwing: CancellationError())
                case .success: continuation.resume()
                case nil: break
                }
            }
        } onCancel: {
            let continuation = self.state.withLock { state -> CheckedContinuation<Void, any Error>? in
                guard let index = state.sleepers.firstIndex(where: { $0.id == id }) else { return nil }
                return state.sleepers.remove(at: index).continuation
            }
            continuation?.resume(throwing: CancellationError())
        }
    }

    /// Sleeps that end from now on stay unresumed until `releaseWakes`: ended, so a cancel no longer reaches them.
    package func holdWakes() {
        state.withLock { $0.holdsWakes = true }
    }

    package var heldWakes: Int {
        state.withLock { $0.held.count }
    }

    package func releaseWakes() {
        let held = state.withLock { state in
            let held = state.held
            state.held = []; state.holdsWakes = false
            return held
        }
        for sleeper in held {
            sleeper.continuation.resume()
        }
    }

    package func advance(_ seconds: TimeInterval) {
        let ready = state.withLock { state in
            state.now += seconds
            let ready = state.sleepers.filter { $0.deadline <= state.now }
            state.sleepers.removeAll { $0.deadline <= state.now }
            guard state.holdsWakes else { return ready }
            state.held += ready
            return []
        }
        for sleeper in ready {
            sleeper.continuation.resume()
        }
    }
}

package actor FakeProviderSystem: ProviderSystem {
    package private(set) var settings: [NESettings?] = []
    package private(set) var reasserting = false
    package private(set) var descriptors = 0
    package private(set) var cancels: [TunnelError] = []
    private let clock: TestClock
    private let delay: TimeInterval
    package var delayClear = false
    private var pathContinuations: [AsyncStream<ProviderPath>.Continuation] = []
    private var descriptor: Int32 = 42
    private var holdReasserting = false
    private var parkedReasserting: [CheckedContinuation<Void, Never>] = []
    /// Arm "apply" to have iOS refuse the next settings; clearing them never fails.
    package nonisolated let faults = FaultInjector()
    /// What a device's path monitor delivers first, as soon as monitoring starts: the physical interface, whatever has
    /// or has not changed. A test that wants no opening update passes nil.
    package static let openingPath = ProviderPath(satisfied: true, interfaceIndex: 4, gateways: ["192.0.2.1"])
    private let opening: ProviderPath?
    package init(clock: TestClock, delay: TimeInterval = 0, opening: ProviderPath? = FakeProviderSystem.openingPath) {
        self.clock = clock; self.delay = delay; self.opening = opening
    }

    package func apply(_ settings: NESettings?) async throws {
        self.settings.append(settings)
        if settings != nil, let refusal = faults.fault(at: "apply", as: SettingsRefused.self) {
            throw refusal
        }
        let wait = settings == nil ? (delayClear ? 20 : 0) : delay
        if wait > 0 {
            try await clock.sleep(until: clock.continuousNow + wait)
        }
    }

    package func setDelayClear(_ value: Bool) {
        delayClear = value
    }

    package func findUTunDescriptor() -> Int32 {
        descriptors += 1; return descriptor
    }

    /// What the scan finds from now on; -1 is no descriptor.
    package func setDescriptor(_ value: Int32) {
        descriptor = value
    }

    package func paths() async -> AsyncStream<ProviderPath> {
        if holdPaths {
            await withCheckedContinuation { parkedPaths.append($0) }
        }
        let (stream, continuation) = AsyncStream<ProviderPath>.makeStream()
        pathContinuations.append(continuation)
        if let opening {
            continuation.yield(opening)
        }
        return stream
    }

    /// Delivers a path to the newest stream the controller subscribed to.
    package func yieldPath(_ path: ProviderPath) {
        pathContinuations.last?.yield(path)
    }

    private var holdPaths = false
    private var parkedPaths: [CheckedContinuation<Void, Never>] = []

    /// The next `paths` calls park, ignoring cancellation, until `releasePaths`.
    package func setHoldPaths() {
        holdPaths = true
    }

    package var pathsParked: Int {
        parkedPaths.count
    }

    package func releasePaths() {
        holdPaths = false
        let waiting = parkedPaths; parkedPaths = []
        for continuation in waiting {
            continuation.resume()
        }
    }

    /// Parks `setReasserting` calls, ignoring cancellation like a system call already issued, until `releaseReasserting`.
    package func setHoldReasserting(_ value: Bool) {
        holdReasserting = value
    }

    package var reassertingParked: Int {
        parkedReasserting.count
    }

    package func releaseReasserting() {
        holdReasserting = false
        let waiting = parkedReasserting; parkedReasserting = []
        for continuation in waiting {
            continuation.resume()
        }
    }

    package func setReasserting(_ value: Bool) async {
        reasserting = value
        if holdReasserting {
            await withCheckedContinuation { parkedReasserting.append($0) }
        }
    }

    package func cancel(_ error: TunnelError) {
        cancels.append(error)
    }
}

package struct FakeProfileLoader: ProviderProfileLoading {
    package let profile: TunnelProfile
    package func load(_ id: UUID) throws -> TunnelProfile {
        guard id == profile.id else { throw TunnelError.profileNotFound(id) }
        return profile
    }
}

/// iOS did not take the settings.
package struct SettingsRefused: Error {}

/// Arm "secrets" to have the next load fail, as the Keychain does before the first unlock.
package struct FakeSecretLoader: ProviderSecretLoading {
    package var faults = FaultInjector()
    package func load(for profile: TunnelProfile) throws -> ParsedSecrets {
        if let error = faults.fault(at: "secrets", as: TunnelError.self) {
            throw error
        }
        var data = Data(repeating: 3, count: 32)
        return try ParsedSecrets(bytes: SecretBytes(wiping: &data), references: [profile.secrets.privateKey: 0 ..< 32])
    }
}

package actor FakeResolver: ProviderEndpointResolving {
    package private(set) var queries: [UInt32?] = []
    package func resolve(_ profile: TunnelProfile, interfaceIndex: UInt32?) -> [PublicKey: Endpoint] {
        queries.append(interfaceIndex)
        return Dictionary(uniqueKeysWithValues: profile.peers.compactMap { peer in peer.endpoint.map { (peer.publicKey, $0) } })
    }
}

package func eventually(_ condition: () async -> Bool, sourceLocation: SourceLocation = #_sourceLocation) async {
    // Bounded by time, not by a number of turns: on a busy machine the turns can run out before the awaited work was scheduled.
    let deadline = ContinuousClock.now + .seconds(20)
    var turns = 0
    repeat {
        if await condition() {
            return
        }
        turns += 1
        if turns < 1000 { await Task.yield() } else { try? await Task.sleep(for: .milliseconds(1)) }
    } while ContinuousClock.now < deadline && !Task.isCancelled
    Issue.record("Condition did not become true", sourceLocation: sourceLocation)
}

/// Produces a fresh engine for each generation of the same controller.
package final class RecordingEngineFactory: Sendable {
    private let storage = Mutex<[FakeEngine]>([])
    /// Shared by every engine this factory makes, so a test can arm a fault for the next generation.
    package let faults = FaultInjector()
    package var engines: [FakeEngine] {
        storage.withLock { $0 }
    }

    package func make(_ configuration: EngineConfiguration) throws -> any EngineControlling {
        let engine = FakeEngine(configuration: configuration, faults: faults)
        storage.withLock { $0.append(engine) }
        return engine
    }
}
