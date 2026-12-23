// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// Session-only, bounded measurements behind the live rates; no disk history and no invented samples.
    public struct MacSessionTraffic {
        /// True once a measured delta exists for the current generation. Nothing reads the delta history itself (the rate and
        /// the menu graph take only `rates`), so no sample array is retained.
        private var measured = false
        private var previous: TunnelStatistics?
        private var rate: Rates?
        public private(set) var startedAt: Date?
        /// Expected statistics cadence; longer gaps have no measured delta.
        public static let samplingInterval: TimeInterval = 2
        /// How far a new sample may be ahead of the display clock: its one-second tick and some delay in firing it.
        package static let displayLead: TimeInterval = 1.5
        public init() {}

        /// A rate belongs to one pair of measured samples, never the service's placeholder rate.
        public struct Rates: Equatable {
            public let generation: UInt64
            public let sampledAt: Date
            public let download: Double
            public let upload: Double
        }

        /// Missing, future or old samples cannot be described as a live rate.
        public func rates(at date: Date, generation: UInt64) -> Rates? {
            guard let rate, rate.generation == generation,
                  date >= rate.sampledAt,
                  date.timeIntervalSince(rate.sampledAt) <= Self.samplingInterval * 2.5 else { return nil }
            return rate
        }

        /// Records an observed transition to active; sample arrival never defines session age.
        public mutating func startSession(at date: Date?) {
            startedAt = date
        }

        public var hasMeasurements: Bool {
            measured
        }

        /// A replayed sample cannot restore counters after a failed request or replace newer totals.
        package func accepts(_ value: TunnelStatistics) -> Bool {
            guard let previous, previous.generation == value.generation else { return true }
            return value.sampledAt > previous.sampledAt
        }

        public mutating func append(_ value: TunnelStatistics) {
            guard !value.peers.isEmpty else { rate = nil; previous = nil; return }
            guard accepts(value) else { return }
            rate = nil
            guard let previous, previous.generation == value.generation else {
                measured = false; previous = value; return
            }
            defer { self.previous = value }
            guard value.sampledAt.timeIntervalSince(previous.sampledAt) <= Self.samplingInterval * 2.5 else { return }
            guard let delta = deltas(from: previous, to: value) else { measured = false; return }
            let interval = value.sampledAt.timeIntervalSince(previous.sampledAt)
            rate = Rates(
                generation: value.generation,
                sampledAt: value.sampledAt,
                download: delta.received / interval,
                upload: delta.sent / interval,
            )
            measured = true
        }

        private func deltas(from old: TunnelStatistics, to new: TunnelStatistics) -> (received: Double, sent: Double)? {
            let before = Dictionary(old.peers.map { ($0.publicKey, $0) }, uniquingKeysWith: { first, _ in first })
            let oldKeys = Set(before.keys)
            guard oldKeys.count == old.peers.count, new.peers.count == old.peers.count,
                  Set(new.peers.map(\.publicKey)) == oldKeys else { return nil }
            var received = 0.0
            var sent = 0.0
            for peer in new.peers {
                guard let previous = before[peer.publicKey],
                      peer.rxBytes >= previous.rxBytes, peer.txBytes >= previous.txBytes else { return nil }
                received += Double(peer.rxBytes - previous.rxBytes)
                sent += Double(peer.txBytes - previous.txBytes)
            }
            return (received, sent)
        }
    }
#endif
