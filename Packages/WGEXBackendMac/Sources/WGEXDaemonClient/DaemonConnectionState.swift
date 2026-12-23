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
    /// After an app update the running service is older than this app and speaks the older `protocolVersion`: it can only be
    /// asked to step aside for the update.
    case serviceOutdated(daemonBuild: Int, protocolVersion: Int)

    /// The wire error with the same meaning, for the command line's fixed words.
    package var wireError: DaemonError? {
        switch self {
        case .appTooOld: nil
        case let .serviceOutdated(_, version): .unsupportedProtocolVersion(version)
        }
    }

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
    /// The service is older than this app and speaks an older protocol version; the update hand-over replaces it.
    case serviceOutdated

    package init(_ error: any Error) {
        switch error as? DaemonClientError {
        case .appTooOld: self = .appTooOld; return
        case .serviceOutdated: self = .serviceOutdated; return
        case nil: break
        }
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
