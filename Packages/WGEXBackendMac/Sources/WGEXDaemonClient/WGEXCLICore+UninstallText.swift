// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import WGEXDaemonProtocol

internal extension WGEXCLICore {
    static let uninstallNext = "open WGEX to finish removing the background service and login item"

    /// The uninstall the daemon holds (M05-T14): completed, or in progress with the step still owed. A completed one the
    /// A replacement executable reports setup; a restart still needs service removal finished.
    static func uninstallText(_ uninstall: UninstallProgress) -> String {
        let purge = uninstall.purgeState ? " (purge)" : ""
        if uninstall.completed, uninstall.relaunched {
            return "service reinstalled; open WGEX to finish setting up\n"
        }
        guard !uninstall.completed else { return "uninstall: completed\(purge); the service is uninstalled; \(uninstallNext)\n" }
        let step = uninstall.pendingStep.map { "; step \($0.rawValue) pending" } ?? ""
        return "uninstall: in progress\(purge)\(step); run wgex uninstall again to resume\n"
    }
}
