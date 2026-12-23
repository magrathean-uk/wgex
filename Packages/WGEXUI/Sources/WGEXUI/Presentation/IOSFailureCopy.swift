// SPDX-License-Identifier: MIT

import WGEXCore

/// Plain reasons on iPhone and iPad for a tunnel that did not start and for a refused VPN permission. Fixed text per
/// category: nothing from the error, the profile, a key or an endpoint is ever put into a message.
public nonisolated enum IOSFailureCopy {
    /// The person refused the system's prompt to add a VPN configuration.
    public static let permissionNeeded = "WGEX needs permission to add VPN configurations. Try again and choose Allow."

    /// Why a tunnel did not start, from the category the extension or the system reported.
    public static func startFailure(_ error: TunnelError) -> String {
        error == .permissionDenied ? permissionNeeded : "The tunnel could not start. \(cause(error) ?? "Try again.")"
    }

    /// The cause and what to do about it, to follow a sentence that already says the start failed; nil when nothing is known.
    public static func cause(_ error: TunnelError) -> String? {
        switch error {
        case .permissionDenied: permissionNeeded
        case .secretsUnavailable: "Its keys are not available yet. Unlock this device and try again."
        case .invalidConfiguration, .profileNotFound: "Its settings need attention. Review the tunnel and save it again."
        case .timedOut: "The network did not answer in time. Check the connection and try again."
        case .engine: "The tunnel engine reported an error. Review the tunnel and try again."
        // `anotherVPNActive` is the Mac service's refusal; nothing on iPhone or iPad raises it.
        case .anotherTunnelActive, .anotherVPNActive, .revisionConflict, .busy, .backendUnavailable, .serviceRecovering, .cancelled:
            nil
        }
    }
}
