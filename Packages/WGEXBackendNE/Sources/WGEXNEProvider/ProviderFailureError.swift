// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// How a failure leaves the extension for the app. NE hands the error that ended a start, or that cancelled the tunnel, to
/// the app as the connection's last disconnect error. It travels as a bare category code with no text, so nothing about
/// a key, a configuration or an endpoint can ride along. `WGEXNEClient.DisconnectReason` reads the same codes; both
/// tables are pinned by tests.
public enum ProviderFailureError {
    public static let domain = "wgex.provider"

    public enum Code: Int, Sendable, CaseIterable {
        case secretsUnavailable = 1, invalidConfiguration = 2, timedOut = 3, engine = 4, permissionDenied = 5, other = 6
    }

    public static func code(for error: any Error) -> Code {
        switch ProviderController.failure(error) {
        case .secretsUnavailable: .secretsUnavailable
        case .invalidConfiguration, .profileNotFound: .invalidConfiguration
        case .timedOut: .timedOut
        case .engine: .engine
        case .permissionDenied: .permissionDenied
        case .anotherTunnelActive, .anotherVPNActive, .revisionConflict, .busy, .backendUnavailable, .serviceRecovering, .cancelled: .other
        }
    }

    public static func nsError(for error: any Error) -> NSError {
        NSError(domain: domain, code: code(for: error).rawValue)
    }
}
