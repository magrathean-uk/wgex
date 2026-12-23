// SPDX-License-Identifier: Apache-2.0 AND MIT
// swiftformat:disable redundantInternal

// Adapted from firezone swift/apple FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift at
// 229ac31b37b5fbde2961e7f87df8181abd7fd46f, Apache-2.0
// Copyright Firezone, Inc. Licensed under Apache-2.0; see Vendor/firezone/NOTICE and LICENSE.
import Foundation
import WGEXCore

public extension NEManagerClient {
    /// One sample of the reported tunnel: per-peer bytes received and sent and the last handshake.
    func statistics() async throws(TunnelError) -> TunnelStatistics {
        do {
            guard let focus else { throw TunnelError.backendUnavailable }
            switch try await awaitReply(send(focus, .statistics)) {
            case let .statistics(sample): return sample
            case let .error(error): throw error
            default: throw TunnelError.backendUnavailable
            }
        } catch { throw Self.map(error) }
    }
}

/// A provider message handed to the system; `gate` takes the first outcome for the caller.
internal struct ProviderExchange: Sendable {
    internal let gate: SingleResume<Data>
}

internal extension NEManagerClient {
    /// Hands the message to the system at once, unless the caller has already been cancelled.
    func send(_ id: UUID, _ message: ProviderMessage) throws -> ProviderExchange {
        try Task.checkCancellation()
        let data = try ProviderCodec.encode(message)
        let gate = SingleResume<Data>(), system = system
        let delivery = Task.detached {
            do {
                try await gate.finish(.success(system.sendProviderMessage(id, data: data)))
            } catch { gate.finish(.failure(error)) }
        }
        gate.attach(delivery)
        return ProviderExchange(gate: gate)
    }

    /// A reply that misses the deadline fails with `.timedOut`; the abandoned send is cancelled and its late result dropped.
    /// The race is unstructured on purpose: a system that ignores cancellation must not hold the caller past the deadline.
    /// `timer` replaces the client's own sleep for the deadline.
    func awaitReply(
        _ exchange: ProviderExchange, sleep timer: (@Sendable (Duration) async throws -> Void)? = nil,
    ) async throws -> ProviderReply {
        let gate = exchange.gate, sleep = timer ?? sleep, timeout = providerMessageTimeout
        let data = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, any Error>) in
                gate.install(continuation)
                gate.attach(Task.detached {
                    do {
                        try await sleep(timeout)
                        gate.finish(.failure(TunnelError.timedOut))
                    } catch {}
                })
            }
        } onCancel: { gate.finish(.failure(CancellationError())) }
        return try ProviderCodec.decode(ProviderReply.self, from: data)
    }
}
