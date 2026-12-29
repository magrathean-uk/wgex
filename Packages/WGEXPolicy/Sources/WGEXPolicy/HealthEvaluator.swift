// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// Monotonic elapsed time; callers supply a clock without introducing timers or I/O into policy.
public protocol HealthClock: Sendable {
    var now: Duration { get }
}

/// Projection of EngineEvent, kept here to preserve the Core-only package dependency.
/// The networking owner maps engine dates to its monotonic timeline and forwards these events.
public enum HealthInput: Sendable, Hashable {
    /// The engine has already observed one complete no-response window of `peer` when it emits this event.
    case txWithoutRx(peer: PublicKey? = nil, since: Duration)
    case handshakeCompleted(peer: PublicKey? = nil, at: Date)
    /// Reception from any peer; it does not say which one.
    case rx
}

public enum HealthPathState: Sendable { case satisfied, unsatisfied }
public enum HealthCarrierState: Sendable { case connected, disconnected }

public struct HealthEvaluation: Sendable, Hashable {
    public enum Request: Sendable, Hashable {
        /// A new handshake with every peer; the failure named none.
        case forceHandshake
        /// A new handshake with this peer alone: it is silent, or its last handshake is too old to vouch for the tunnel.
        case forceHandshakeWith(PublicKey)
    }

    public let level: TunnelHealth.Level
    public let lastHandshake: Date?
    /// Monotonic start supplied by the engine for the current failure episode.
    public let txWithoutRxSince: Duration?
    /// Execute each emitted request once, then evaluate again after the probe grace.
    public let requests: [Request]
}

/// Pure state machine: no sleeps, callbacks, engine dependency or side effects.
/// A delivered txWithoutRx event counts as the first completed failure window;
/// a further full window without reception counts as the second. Repeated events
/// for the same failure episode do not accelerate judgement or repeat the probe.
///
/// Each peer has its own episode: only its own handshake ends it, so the answers of one
/// server never ask again for another that stays silent. The level is the tunnel's: a silent
/// peer lowers it only while no other peer is known to answer. When a peer is silent, a handshake
/// of another one counts only as long as its session lasts; after that this peer is asked too.
public struct HealthEvaluator<Time: HealthClock>: Sendable {
    private struct Failure {
        let observed: Duration
        let since: Duration
        var probeAt: Duration?
    }

    private let clock: Time
    private let thresholds: HealthThresholds
    private var path: HealthPathState
    private var carrier: HealthCarrierState
    private var lastActivity: Duration
    /// Open failure episodes; the nil key is an episode the engine named no peer for.
    private var failures: [PublicKey?: Failure] = [:]
    /// Peers whose last sign is a handshake, and when it was.
    private var answering: [PublicKey: Duration] = [:]
    /// Something was received since a named peer was last reported silent; the engine does not say from whom.
    private var heardSinceReport = false
    /// Idle peers with an expired handshake that have not been asked for a new one yet.
    private var expired: Set<PublicKey> = []
    private var recoveringAt: Duration?
    private var lastHandshake: Date?

    public init(
        clock: Time, thresholds: HealthThresholds = .standard,
        path: HealthPathState = .satisfied, carrier: HealthCarrierState = .connected,
    ) {
        self.clock = clock; self.thresholds = thresholds; self.path = path; self.carrier = carrier
        lastActivity = clock.now
    }

    public mutating func consume(_ input: HealthInput) -> HealthEvaluation {
        let now = clock.now
        lastActivity = now
        switch input {
        case let .txWithoutRx(peer, since):
            if let peer {
                heardSinceReport = false
                answering.removeValue(forKey: peer)
                for (other, answeredAt) in answering where now - answeredAt > thresholds.handshakeLifetime {
                    answering.removeValue(forKey: other); expired.insert(other)
                }
            } else {
                answering = [:]
            }
            if failures[peer] == nil {
                failures[peer] = Failure(observed: now, since: min(since, now))
                recoveringAt = nil
            }
        case let .handshakeCompleted(peer, at):
            lastHandshake = at; recoveringAt = nil
            if let peer {
                answering[peer] = now; expired.remove(peer)
                failures.removeValue(forKey: peer); failures.removeValue(forKey: nil)
            } else {
                failures = [:]
            }
        case .rx:
            heardSinceReport = true
            if failures.removeValue(forKey: nil) != nil {
                recoveringAt = now
            }
        }
        return evaluate()
    }

    public mutating func updatePath(_ path: HealthPathState) -> HealthEvaluation {
        if path == .unsatisfied {
            for peer in failures.keys {
                failures[peer]?.probeAt = nil
            }
        }
        self.path = path
        return evaluate()
    }

    public mutating func updateCarrier(_ carrier: HealthCarrierState) -> HealthEvaluation {
        self.carrier = carrier
        return evaluate()
    }

    /// Called on events or by the networking owner's bookkeeping tick, never UI sampling.
    public mutating func evaluate() -> HealthEvaluation {
        let now = clock.now
        guard path == .satisfied else { return result(.offline) }
        guard carrier == .connected else { return result(.degraded(reason: "carrierUnavailable")) }
        let requests = probe(at: now)
        // With another peer answering, one silent peer says nothing about the tunnel as a whole. Without one, the peer that
        // fell silent last decides, so it gets its own probe and grace first.
        if !anotherAnswers(at: now), let failure = failures.values.max(by: { $0.observed < $1.observed }) {
            let elapsed = max(.zero, now - failure.observed)
            let window = max(.nanoseconds(1), thresholds.txWithoutRxWindow)
            // Compare durations rather than converting to floating point or overflowing a window counter.
            let additional = max(1, thresholds.unresponsiveWindows) - 1
            let judgementAfter = window * additional
            if let probeAt = failure.probeAt, elapsed >= judgementAfter, now - probeAt >= thresholds.probeGrace {
                return result(.unresponsive, requests: requests)
            }
            return result(.degraded(reason: "txWithoutRx"), requests: requests)
        }
        if let recoveringAt {
            guard now - recoveringAt >= thresholds.recoveryWindow else {
                return result(.degraded(reason: "recovering"), requests: requests)
            }
            self.recoveringAt = nil
        }
        return result(now - lastActivity >= thresholds.idleAfter ? .idle : .healthy, requests: requests)
    }

    /// Whether a peer that is not silent vouches for the tunnel. Its handshake does so for the life of its session, and the level
    /// says so at once, between two reports of the silent peer too; the next report then asks for a new handshake (`consume`).
    /// Anything received since the last report counts as well: a session is alive, perhaps that of the peer reported silent.
    private func anotherAnswers(at now: Duration) -> Bool {
        guard !answering.isEmpty else { return false }
        return heardSinceReport || answering.values.contains { now - $0 <= thresholds.handshakeLifetime }
    }

    /// Asks each silent peer for a handshake once per episode, and each peer whose handshake has expired once.
    private mutating func probe(at now: Duration) -> [HealthEvaluation.Request] {
        let unasked = failures.filter { $0.value.probeAt == nil }.map(\.key)
        for peer in unasked {
            failures[peer]?.probeAt = now
        }
        let requests: [HealthEvaluation.Request] = unasked.map { $0.map(HealthEvaluation.Request.forceHandshakeWith) ?? .forceHandshake }
        // One that has its own open episode is asked there.
        let idle = expired.filter { failures[$0] == nil }
        expired = []
        return requests + idle.map(HealthEvaluation.Request.forceHandshakeWith)
    }

    private func result(_ level: TunnelHealth.Level, requests: [HealthEvaluation.Request] = []) -> HealthEvaluation {
        HealthEvaluation(
            level: level, lastHandshake: lastHandshake, txWithoutRxSince: failures.values.min { $0.since < $1.since }?.since,
            requests: requests,
        )
    }
}
