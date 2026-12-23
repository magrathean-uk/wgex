// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation

/// Keeps watching after setup: is another VPN configuration now in charge instead of WGEX's? iOS keeps one VPN active, and
/// turning another app's configuration on disables ours. Only our own configurations can be read, so the verdict rests on
/// two signs: our configuration is no longer enabled, or it is down (status invalid or disconnected) while the network path
/// shows another VPN-like interface. The second sign is a hint, never proof, as the setup hint is.
public nonisolated enum IOSVPNTakeover {
    /// The system's connection status of a configuration (`NEVPNStatus`).
    public enum Status: Sendable, Equatable {
        case invalid, disconnected, connecting, connected, reasserting, disconnecting
        internal var isDown: Bool { self == .invalid || self == .disconnected }
    }

    /// One of WGEX's configurations as the system reports it.
    public struct Reading: Sendable, Equatable {
        public var profileID: UUID
        public var isEnabled: Bool
        public var isOnDemandEnabled: Bool
        public var status: Status

        public init(profileID: UUID, isEnabled: Bool, isOnDemandEnabled: Bool, status: Status) {
            self.profileID = profileID; self.isEnabled = isEnabled
            self.isOnDemandEnabled = isOnDemandEnabled; self.status = status
        }
    }

    /// What the banner says happened.
    public enum Cause: Sendable, Equatable {
        /// WGEX's configuration is no longer enabled: another VPN configuration was turned on.
        case configurationDisabled
        /// WGEX's tunnel is down and another VPN seems to be up.
        case droppedForOtherVPN
    }

    public struct Notice: Sendable, Equatable {
        public var profileID: UUID
        public var cause: Cause
        public init(profileID: UUID, cause: Cause) {
            self.profileID = profileID; self.cause = cause
        }
    }

    /// The tunnel WGEX is meant to be keeping on: one whose on-demand is on, or the one the person connected and has not
    /// turned off. `userWanted` is that last one. Returns nil while the tunnel is up or on its way up, while the app itself is
    /// changing it (`appIsChangingTunnel`), and for tunnels that no longer exist. Also nil while another WGEX tunnel is up or on
    /// its way up: iOS then disabled the wanted one for that tunnel, not for another app's VPN.
    public static func notice(
        readings: [Reading], userWanted: UUID?, otherVPNSeemsActive: Bool, knownIDs: [UUID], appIsChangingTunnel: Bool,
    ) -> Notice? {
        guard !appIsChangingTunnel else { return nil }
        let isOurs = readings.contains { reading in
            switch reading.status {
            case .connecting, .connected, .reasserting: knownIDs.contains(reading.profileID)
            case .invalid, .disconnected, .disconnecting: false
            }
        }
        guard !isOurs else { return nil }
        let wanted = readings.filter { known in
            knownIDs.contains(known.profileID) && (known.isOnDemandEnabled || known.profileID == userWanted)
        }
        // The tunnel the person asked for comes first.
        for reading in wanted.sorted(by: { $0.profileID == userWanted && $1.profileID != userWanted }) {
            switch reading.status {
            case .connecting, .connected, .reasserting, .disconnecting: continue
            case .invalid, .disconnected: break
            }
            if !reading.isEnabled { return Notice(profileID: reading.profileID, cause: .configurationDisabled) }
            if otherVPNSeemsActive { return Notice(profileID: reading.profileID, cause: .droppedForOtherVPN) }
        }
        return nil
    }
}
