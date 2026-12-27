// SPDX-License-Identifier: MIT
import WGEXCore
import WGEXDaemonProtocol

public extension DaemonError {
    /// The shell-facing category of a daemon error; payload text never crosses.
    var tunnelError: TunnelError {
        presentation.tunnelError
    }
}
