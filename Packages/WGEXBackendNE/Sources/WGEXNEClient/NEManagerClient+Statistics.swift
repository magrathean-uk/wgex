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

    /// Starts the provider's statistics subscription on the reported tunnel. The caller samples with `statistics()` only while it shows
    /// them and ends with `stopStatistics()`; nothing is polled here. A request whose outcome is unknown (no reply by the deadline,
    /// cancelled after it was handed over, unreadable reply) is withdrawn: this throws at once, and the unsubscribe follows the request's
    /// send in the background, so a request that reaches the provider late is still ended after it.
    func startStatistics(interval: TimeInterval) async throws(TunnelError) {
        await acquireStatistics()
        // A withdrawal takes the gate with it and releases it once its unsubscribe has followed the request.
        var withdrawing = false
        defer {
            if !withdrawing {
                releaseStatistics()
            }
        }
        do {
            try Task.checkCancellation()
            guard let focus else { throw TunnelError.backendUnavailable }
            if let previous = statisticsSubscription, previous != focus {
                await unsubscribe(previous)
            }
            let kept = statisticsSubscription
            let exchange = try send(focus, .subscribeStats(interval: interval))
            statisticsSubscription = focus
            let reply: ProviderReply
            do {
                reply = try await awaitReply(exchange)
            } catch {
                withdrawing = true
                withdraw(focus, after: exchange.delivery)
                throw error
            }
            switch reply {
            case .ok: return
            case let .error(error):
                // The provider rejected the request and kept whatever subscription it had; a stop still ends that one.
                statisticsSubscription = kept
                throw error
            default:
                await unsubscribe(focus)
                throw TunnelError.backendUnavailable
            }
        } catch { throw Self.map(error) }
    }

    /// Ends the subscription `startStatistics` began, after any start or withdrawal still under way. A tunnel that has gone
    /// away has no subscription left, so an undelivered message is not an error.
    func stopStatistics() async {
        await acquireStatistics()
        defer { releaseStatistics() }
        guard let manager = statisticsSubscription else { return }
        await unsubscribe(manager)
    }
}

/// A provider message handed to the system. `gate` takes the first outcome for the caller; `delivery` is the system's send
/// itself and ends only when that send has returned or thrown, which can be after the deadline or the caller's cancellation.
internal struct ProviderExchange: Sendable {
    internal let gate: SingleResume<Data>
    internal let delivery: Task<Void, Never>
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
        return ProviderExchange(gate: gate, delivery: delivery)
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

    /// Ends a subscription whose request may still reach the provider, without holding the caller. The subscription stays
    /// tracked and the statistics gate held until the request's send has ended and an unsubscribe has followed it, so no
    /// stop or start overtakes the request and a late delivery is always ended after it arrives.
    func withdraw(_ manager: UUID, after delivery: Task<Void, Never>) {
        Task { await self.finishWithdrawal(manager, after: delivery) }
    }

    func finishWithdrawal(_ manager: UUID, after delivery: Task<Void, Never>) async {
        defer { releaseStatistics() }
        await delivery.value
        await unsubscribe(manager)
    }

    /// Best effort, and sent even when the caller has been cancelled, so a withdrawn subscription is always asked to end.
    /// Returns once the system's send of it has ended, so no later statistics request reaches the provider ahead of it.
    func unsubscribe(_ manager: UUID) async {
        await Task { await self.sendUnsubscribe(manager) }.value
        if statisticsSubscription == manager {
            statisticsSubscription = nil
        }
    }

    func sendUnsubscribe(_ manager: UUID) async {
        guard let exchange = try? send(manager, .unsubscribeStats) else { return }
        _ = try? await awaitReply(exchange)
        await exchange.delivery.value
    }

    func acquireStatistics() async {
        if statisticsBusy {
            await withCheckedContinuation { statisticsWaiters.append($0) }
        } else {
            statisticsBusy = true
        }
    }

    func releaseStatistics() {
        if statisticsWaiters.isEmpty {
            statisticsBusy = false
        } else {
            statisticsWaiters.removeFirst().resume()
        }
    }
}
