// SPDX-License-Identifier: MIT
import WGEXDaemonProtocol

/// Connection metadata only; no daemon-provided text or secret material reaches UI copy.
public enum DaemonConnectionState: Sendable, Equatable {
    case disconnected(lastError: DaemonConnectionFailure?)
    case connecting
    case connected(daemonBuild: Int)
    case secureInstallRequired(daemonBuild: Int)
}

/// A refusal the client decides itself, from the daemon's hello reply.
public enum DaemonClientError: Error, Sendable, Equatable {
    /// The service is current but this app is older than the service (or than the service's minimum app build): update the app.
    case appTooOld

    /// A service below the trusted floor is a downgrade; an app older than the service is this different refusal.
    package static func admit(_ hello: HelloReply, build: Int, minimumDaemonBuild: Int) throws {
        guard hello.protocolVersion == Envelope.currentProtocolVersion else {
            throw DaemonError.unsupportedProtocolVersion(hello.protocolVersion)
        }
        guard hello.daemonBuild >= minimumDaemonBuild else { throw DaemonError.downgradeDetected }
        guard build >= hello.minimumClientBuild, build >= hello.daemonBuild else { throw appTooOld }
    }
}

public enum DaemonConnectionFailure: String, Sendable {
    case unavailable, unauthorised, downgradeDetected, appTooOld, protocolMismatch, secretsUnavailable, secureInstallRequired

    package init(_ error: any Error) {
        if error as? DaemonClientError == .appTooOld { self = .appTooOld; return }
        switch error as? DaemonError {
        case .notAuthorised, .unauthorised: self = .unauthorised
        case .downgradeDetected: self = .downgradeDetected
        case .unsupportedProtocolVersion, .malformedMessage: self = .protocolMismatch
        case .secretsUnavailable: self = .secretsUnavailable
        case .secureInstallRequired: self = .secureInstallRequired
        default: self = .unavailable
        }
    }
}
