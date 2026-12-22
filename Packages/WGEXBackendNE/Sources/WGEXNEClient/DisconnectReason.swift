// SPDX-License-Identifier: MIT

import Foundation
import NetworkExtension
import WGEXCore

/// Reads the error that ended a connection as a category, never as text: the system's own message and any payload are dropped,
/// so a reason shown to the person can carry no key, configuration or endpoint.
package enum DisconnectReason {
    /// The extension's own codes (`ProviderFailureError` in WGEXNEProvider writes the same table).
    package static let providerDomain = "wgex.provider"

    package static func category(domain: String, code: Int) -> TunnelError {
        switch domain {
        case providerDomain: providerCategory(code)
        case NEVPNConnectionErrorDomain: systemCategory(code)
        default: .backendUnavailable
        }
    }

    private static func providerCategory(_ code: Int) -> TunnelError {
        switch code {
        case 1: .secretsUnavailable
        case 2: .invalidConfiguration(.invalidProfile)
        case 3: .timedOut
        case 4: .engine(code: 0)
        case 5: .permissionDenied
        default: .backendUnavailable
        }
    }

    private static func systemCategory(_ code: Int) -> TunnelError {
        switch NEVPNConnectionError(rawValue: code) {
        case .noNetworkAvailable?, .serverAddressResolutionFailed?, .serverNotResponding?, .serverDead?, .unrecoverableNetworkChange?:
            .timedOut
        case .configurationFailed?, .configurationNotFound?: .invalidConfiguration(.invalidProfile)
        default: .backendUnavailable
        }
    }

    package static func category(_ error: any Error) -> TunnelError {
        let bridged = error as NSError
        return category(domain: bridged.domain, code: bridged.code)
    }

    /// What a save throws when the person refused the system's permission prompt for VPN configurations
    /// (`NEVPNError.configurationReadWriteFailed`); any other save error is left as it is.
    package static func saveFailure(_ error: any Error) -> any Error {
        (error as? NEVPNError)?.code == .configurationReadWriteFailed ? TunnelError.permissionDenied : error
    }
}
