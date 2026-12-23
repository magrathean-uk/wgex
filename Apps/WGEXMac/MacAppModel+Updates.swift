// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS)
    import WGEXUI

    internal extension MacAppModel {
        /// The person is in the middle of something the app model holds: an editor, an import, an export (one tunnel, all of
        /// them, or diagnostics), setup, or a Connect or Disconnect. Sheets a page keeps to itself are not in it.
        var hasOpenWork: Bool {
            editor != nil || importing || importSaving || exportModel != nil
                || exportAllConfirming || exportAllChoosingFile || exportAllRunning || shell.presentsDiagnosticsExport
                || shell.showsOnboarding || shell.pendingAction != nil || shell.isConnectionRequestInFlight
        }

        /// Starts the update controller (a no-op in Debug and Lab builds and without a configured feed). An update never
        /// restarts the app by itself under open work; the controller also waits while any window shows a sheet.
        func startUpdates() {
            updates.configure(shell: shell)
            updates.observe(shell: shell) { [weak self] in self?.hasOpenWork ?? false }
        }
    }
#endif
