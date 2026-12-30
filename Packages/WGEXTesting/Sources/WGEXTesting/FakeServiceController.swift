// SPDX-License-Identifier: MIT

import Foundation
import Synchronization
import WGEXCore

/// ``ServiceControlling`` stand-in for UI tests and debug windows (ADR-017):
/// it never touches the system.
public final class FakeServiceController: ServiceControlling {
    /// A recorded call.
    public enum Call: Sendable, Hashable {
        /// `register`.
        case register
        /// `unregister`.
        case unregister
        /// `openApproval`.
        case openApproval
    }

    private struct State {
        var current: ServiceState
        var calls: [Call] = []
        var continuations: [UUID: AsyncStream<ServiceState>.Continuation] = [:]
    }

    /// Faults consumed by `register` and `unregister`.
    public let faults: FaultInjector
    private let storage: Mutex<State>

    /// Creates a controller in `initial` state.
    public init(initial: ServiceState = .notRegistered, faults: FaultInjector = FaultInjector()) {
        self.faults = faults
        storage = Mutex(State(current: initial))
    }

    /// Calls received so far.
    public var calls: [Call] {
        storage.withLock { $0.calls }
    }

    /// Streams from ``state`` that are still being read.
    public var subscriberCount: Int {
        storage.withLock { $0.continuations.count }
    }

    /// Moves to `next` and notifies observers (for example "user approved").
    public func transition(to next: ServiceState) {
        // Yielded under the lock, so that every stream sees changes in the order they were stored.
        storage.withLock { state in
            state.current = next
            for continuation in state.continuations.values {
                continuation.yield(next)
            }
        }
    }

    /// Current state first, then every change.
    public var state: AsyncStream<ServiceState> {
        let (stream, continuation) = AsyncStream<ServiceState>.makeStream()
        let id = UUID()
        continuation.onTermination = { [weak self] _ in
            self?.storage.withLock { _ = $0.continuations.removeValue(forKey: id) }
        }
        storage.withLock { state in
            state.continuations[id] = continuation
            continuation.yield(state.current)
        }
        return stream
    }

    /// Moves to `.requiresApproval`.
    public func register() async throws(ServiceError) {
        try record(.register, point: "register")
        transition(to: .requiresApproval)
    }

    /// Moves to `.notRegistered`.
    public func unregister() async throws(ServiceError) {
        try record(.unregister, point: "unregister")
        transition(to: .notRegistered)
    }

    /// Records the request.
    public func openApproval() {
        storage.withLock { $0.calls.append(.openApproval) }
    }

    private func record(_ call: Call, point: FaultInjector.Point) throws(ServiceError) {
        storage.withLock { $0.calls.append(call) }
        if let error = faults.fault(at: point, as: ServiceError.self) {
            throw error
        }
    }
}
