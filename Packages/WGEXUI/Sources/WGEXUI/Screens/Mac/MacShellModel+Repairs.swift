// SPDX-License-Identifier: MIT
#if os(macOS)
    import Foundation
    import WGEXCore

    public extension MacShellModel {
        /// The app reports what is still pending after a launch or activation pass.
        func showPendingRepairs(_ ids: [UUID]) {
            pendingRepairs = ids
            if ids.isEmpty { repairFailure = nil }
        }

        /// The name to show for a pending repair: the saved tunnel's, or a plain description when no document exists.
        func repairTitle(_ id: UUID) -> String {
            profiles.first { $0.id == id }?.name ?? MacStrings.repairUnnamedTunnel
        }

        /// Retry resolves every interrupted save (one pass covers all tunnels). A repair that still cannot finish stays listed
        /// and says why; nothing is hidden or reported as done.
        func retryPendingRepairs() async {
            guard !repairRetrying, let retryRepairs else { return }
            repairRetrying = true
            defer { repairRetrying = false }
            do {
                try await showPendingRepairs(retryRepairs())
                if !pendingRepairs.isEmpty { repairFailure = MacStrings.repairStillPending }
            } catch {
                // A pass that resolved some saves before it threw must not leave their rows listed.
                if let ids = readRepairs?() { pendingRepairs = ids }
                repairFailure = operations.errorCopy(error).message
            }
        }
    }
#endif
