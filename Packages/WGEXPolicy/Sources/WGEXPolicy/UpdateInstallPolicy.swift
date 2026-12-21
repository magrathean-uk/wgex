// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// Why an update that is already downloaded is not installed yet.
public enum UpdateInstallDeferral: Sendable, Hashable {
    /// A tunnel is up, or the kill switch holds traffic for an intended tunnel.
    case tunnelActive
    /// A tunnel is starting, changing or stopping.
    case tunnelConnecting
    /// A cutover trial is armed; replacing the service rolls it back.
    case trialArmed
    /// The tunnel state is not known (no measured report, or reporting is unavailable).
    case statusUnknown
}

/// What an updater does with an update that is ready to install.
public enum UpdateInstallDecision: Sendable, Hashable {
    case install
    case wait(UpdateInstallDeferral)
}

/// ADR-020: updates download on their own but are installed only while no tunnel needs the running app and service, or
/// when the user says so. The policy is a pure function of the daemon's last status, so it never reads the network or
/// the clock and never stops anything.
public enum UpdateInstallPolicy {
    /// - Parameters:
    ///   - status: The last status the app received from the service.
    ///   - userApproved: The user chose to install now. That lifts every wait except an armed trial: replacing the
    ///     service rolls a trial back, and only the user's explicit End Trial may do that.
    public static func decision(for status: TunnelStatus, userApproved: Bool = false) -> UpdateInstallDecision {
        if case .armed = status.cutover { return .wait(.trialArmed) }
        guard let wait = busyReason(status) else { return .install }
        return userApproved ? .install : .wait(wait)
    }

    private static func busyReason(_ status: TunnelStatus) -> UpdateInstallDeferral? {
        if status.reportingUnavailable || status.measuredAt == nil { return .statusUnknown }
        if status.operationInFlight { return .tunnelConnecting }
        switch status.phase {
        case .idle, .failed(_, blockedByPolicy: false, _): return nil
        case .active, .reasserting, .captiveWindow, .failed(_, blockedByPolicy: true, _): return .tunnelActive
        case .preparing, .configuring, .stopping: return .tunnelConnecting
        }
    }
}
