// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS)
    import WGEXUI

    internal extension MacAppModel {
        /// Starts the update controller (a no-op in Debug and Lab builds and without a configured feed). An update never
        /// restarts the app under an open editor, import, export or setup, or while a Connect or Disconnect is pending.
        func startUpdates() {
            updates.configure(shell: shell)
            updates.observe(shell: shell) { [weak self] in
                guard let self else { return false }
                return editor != nil || importing || exportModel != nil || shell.showsOnboarding
                    || shell.pendingAction != nil || shell.isConnectionRequestInFlight
            }
        }
    }
#endif
