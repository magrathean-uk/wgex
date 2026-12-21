// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXPolicy

/// The secure-install gate of startup and its failure policy (M1-33 N1).
package extension TunnelController {
    func requireSecureInstall() async throws {
        let verified = await secureInstall.status().state == .verified
        if verified {
            startup.installWasVerified = true
            if startup.secureInstallRegressed {
                // Healed: the failure policy a regression requested but stage 2's slot kept from running is stale (M1-33 N1).
                startup.secureInstallRegressed = false; maintenanceState.securePolicyPending = false
                maintenanceState.retryAt = clock.now
            }
            return
        }
        if !startup.secureInstallRegressed, startup.installWasVerified || intended != nil || settings.lockdown {
            startup.secureInstallRegressed = true; maintenanceState.securePolicyPending = true
            snapshot.protection = .unknown; snapshot.recoveryFailureReason = .secureInstallRequired; publish()
        }
        try await enforcePendingSecurePolicy()
        throw DaemonError.secureInstallRequired
    }

    /// A flag edge requests one serial blocking operation, including when detected inside another operation. The request
    /// holds only while the regression it was raised for does: `secureInstallRegressed` is the single source of truth, so a
    /// request that outlived a heal is dropped here rather than applied to a healthy tunnel (M1-33 N1; ADR-009: a regression
    /// that is still present still applies the failure policy).
    func enforcePendingSecurePolicy() async throws {
        guard maintenanceState.securePolicyPending, !uninstallFenced else { return }
        guard startup.secureInstallRegressed else { maintenanceState.securePolicyPending = false; return }
        guard operation == nil else { return }
        maintenanceState.securePolicyPending = false
        let epoch = generation
        let task = Task { [self] in
            try withdrawCaptiveException()
            try await applyGated(failurePolicy, generation: epoch)
            try check(epoch)
            snapshot.protection = .unknown; snapshot.recoveryFailureReason = .secureInstallRequired; publish()
        }
        operation = task
        try await awaitOperation(task, generation: epoch)
    }
}
