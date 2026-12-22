// SPDX-License-Identifier: MIT
import WGEXCore

/// One log sentence for a tunnel status, built only from fixed words. Profile names, endpoints, keys, hook text,
/// UUIDs, dates and error payloads never appear, so the sentence is safe to keep in a log and to export.
public enum TunnelStatusSummary {
    public static func sentence(for status: TunnelStatus) -> String {
        var parts = ["Tunnel status changed: \(phase(status.phase))"]
        if case let .failed(error, blocked, needsSecrets) = status.phase {
            parts.append("reason \(reason(error))")
            parts.append(blocked ? "traffic blocked by policy" : "traffic not blocked by policy")
            if needsSecrets {
                parts.append("secrets needed")
            }
        }
        parts.append("protection \(protection(status.protection))")
        if status.reportingUnavailable {
            parts.append("reporting unavailable")
        }
        return parts.joined(separator: ", ")
    }

    public static func phase(_ phase: TunnelPhase) -> String {
        switch phase {
        case .idle: "idle"
        case .preparing: "preparing"
        case .configuring: "configuring"
        case .active: "active"
        case .reasserting: "reasserting"
        case .captiveWindow: "captive window"
        case .stopping: "stopping"
        case .failed: "failed"
        }
    }

    public static func protection(_ state: ProtectionState) -> String {
        switch state {
        case .protected: "protected"
        case .blocked: "blocked"
        case .captiveWindow: "captive window"
        case .unprotected: "unprotected"
        case .unsupported: "unsupported"
        case .unknown: "unknown"
        }
    }

    /// An engine code is a number the engine chose, not text, so it is the only dynamic value kept.
    // One exhaustive catalogue of fixed words: a new error case must add its own word here.
    // swiftlint:disable:next cyclomatic_complexity
    public static func reason(_ error: TunnelError) -> String {
        switch error {
        case .anotherTunnelActive: "another tunnel is active"
        case .profileNotFound: "profile not found"
        case .invalidConfiguration: "invalid configuration"
        case .revisionConflict: "profile changed elsewhere"
        case .busy: "busy"
        case .secretsUnavailable: "secrets unavailable"
        case .backendUnavailable: "background service unavailable"
        case .serviceRecovering: "background service recovering"
        case .permissionDenied: "permission denied"
        case .timedOut: "timed out"
        case let .engine(code): "engine error \(code)"
        case .cancelled: "cancelled"
        case .anotherVPNActive: "another VPN is active"
        }
    }
}
