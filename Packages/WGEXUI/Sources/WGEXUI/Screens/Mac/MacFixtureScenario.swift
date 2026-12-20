// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// A status scenario the Mac debug fixture window can show. Every case is a displayed verdict a fixture status can
    /// produce; `inactive` belongs to profile selection (a profile that does not own the session), so it is not offered.
    public nonisolated enum MacFixtureScenario: String, CaseIterable, Sendable, Hashable {
        case unprotected, protected, connecting, reasserting, blocked, captiveWindow, unsupported, unknown, stale

        /// The verdict the shell is expected to display once the scenario is published.
        public var verdict: ProtectionVerdict {
            ProtectionVerdict(rawValue: rawValue) ?? .unknown
        }

        /// The fixture status and the time it is reported at (a stale scenario is reported twenty seconds late).
        public func report(at now: Date) -> (status: TunnelStatus, receivedAt: Date) {
            let generation = Generation(rawValue: 1)
            var status = TunnelStatus.idle
            switch self {
            case .protected: status.phase = .active(generation); status.protection = .protected
            case .connecting: status.phase = .preparing(generation); status.protection = .blocked
            case .reasserting: status.phase = .reasserting(generation, reason: .wake); status.protection = .blocked
            case .blocked:
                status.phase = .failed(.timedOut, blockedByPolicy: true, needsSecrets: false)
                status.protection = .blocked
            case .captiveWindow:
                let expires = now.addingTimeInterval(300)
                status.phase = .captiveWindow(generation, expires: expires)
                status.protection = .captiveWindow(expires: expires)
            case .unprotected: break
            case .unsupported: status.protection = .unsupported
            case .unknown, .stale: status.protection = .unknown
            }
            return (status, self == .stale ? now.addingTimeInterval(-20) : now)
        }
    }
#endif
