// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Observation
    import WGEXCore
    import WGEXUI

    /// Guided migration off the official WireGuard app, app side: the `scutil` scanner, setup's hand-over to the import
    /// sheet, the first connection after migration and the kill-switch save. Nothing here touches another app's VPN.
    public extension MacAppModel {
        /// The real scanner runs `scutil` read-only. A fake-backend run (tests, previews) keeps the default, which sees nothing.
        func installMigrationScanner() {
            guard !shell.simulated else { return }
            let scanner = ScutilNCScanner(runner: MacScutilRunner())
            shell.migration.scan = { await scanner.scan() }
        }

        // MARK: Setup hand-over

        /// "Choose Files…" on the Bring your WireGuard tunnels step. The setup sheet goes first, then the file picker runs in
        /// the main window, so the Review sheet never stacks on the setup sheet.
        func chooseMigrationFiles() {
            setupResumesAfterImport = true
            leaveSetup(then: .migrationChoose)
        }

        /// Files dropped on the Bring your WireGuard tunnels step; the same import session reads and accounts for each one.
        func importMigrationFiles(_ urls: [URL]) -> Bool {
            guard !urls.isEmpty else { return false }
            setupResumesAfterImport = true
            leaveSetup(then: .migrationDrop(urls))
            return true
        }

        /// The import sheet is gone (or never opened): setup comes back on the same step, now showing what was imported.
        func resumeSetupAfterImport() {
            // Only setup's own hand-over comes back; an import from the menu or Finder leaves the banner to say it is unfinished.
            guard setupResumesAfterImport, !importing else { return }
            setupResumesAfterImport = false
            // A tunnel made with Create Empty Tunnel opens the editor next; setup does not come back over it.
            guard !pendingEmptyTunnel else { return }
            if !shell.resumeMigrationSetup() { shell.showsOnboarding = true }
        }

        /// The migration is open (the setup hand-over, or an unfinished run): an import saves tunnels without connecting them,
        /// and the tunnels it saves count as migrated.
        var setupImportHolds: Bool {
            setupResumesAfterImport || shell.migrationRunActive
        }

        // MARK: Watching

        /// App start: one look for the "WireGuard is on again" warning, and the observer of the migration's next step (a
        /// tunnel's first connection, then its kill-switch save). Neither polls; the menu's `menuOpened` makes the later looks.
        /// The task holds the shell and a weak hook back to this model, so it does not keep the model alive.
        func startMigrationWatching() {
            guard migrationTask == nil else { return }
            let shell = shell
            migrationTask = Task { [weak self] in
                await shell.migration.refreshWatch()
                await Self.observeMigrationWork(
                    shell: shell,
                    editorOpenOn: { self?.editor?.profileID },
                    apply: { await self?.applyKillSwitch(to: $0) ?? .failed },
                )
            }
        }

        /// Ends when `stopObserving` cancels the task.
        private static func observeMigrationWork(
            shell: MacShellModel, editorOpenOn: @escaping @MainActor () -> UUID?,
            apply: @escaping @MainActor (UUID) async -> MigrationKillSwitchSave,
        ) async {
            for await work in Observations({ shell.migrationWork(editorOpenOn: editorOpenOn()) }) {
                guard !Task.isCancelled else { return }
                guard let work else { continue }
                await shell.performMigrationWork(work, applyKillSwitch: apply)
            }
        }

        /// Saves the kill switch on one migrated tunnel through the repository only: the open editor is not touched (no close, no
        /// lost edits), and a running tunnel is restarted in place like any protection edit. Waits while an editor is open on
        /// that tunnel. A tunnel deleted since, or already blocking, counts as saved.
        func applyKillSwitch(to id: UUID) async -> MigrationKillSwitchSave {
            guard editor?.profileID != id else { return .deferred }
            guard var profile = shell.profiles.first(where: { $0.id == id }), !profile.protection.killSwitch else { return .saved }
            profile.protection.killSwitch = true
            do {
                try await saveProtection(profile)
                return .saved
            } catch is ProtectionSaveDeferred {
                return .deferred
            } catch { return .failed }
        }
    }
#endif
