// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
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
            // Opening the app is all WGEX ever does to it: its tunnel is switched by the user.
            let workspace = NSWorkspace.shared
            let appURL = { workspace.urlForApplication(withBundleIdentifier: OfficialWireGuardIdentity.macAppBundleID) }
            shell.migration.wireGuardInstalled = { appURL() != nil }
            shell.migration.openWireGuard = {
                guard let url = appURL() else { return }
                workspace.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
            }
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

        /// App start: one look for the "WireGuard is on again" warning, the observer of the migration's next step (a
        /// tunnel's first connection, then its kill-switch save), and the observer of network changes and wakes. None polls: the
        /// later looks come from the menu opening and from the engine's own report that the network changed or the Mac woke.
        /// The task holds the shell and a weak hook back to this model, so it does not keep the model alive.
        func startMigrationWatching() {
            guard migrationTask == nil else { return }
            let shell = shell
            migrationTask = Task { [weak self] in
                await shell.migration.refreshWatch()
                // One task, so `stopObserving` ends both observers.
                async let network: Void = Self.observeNetworkEvents(shell: shell)
                await Self.observeMigrationWork(
                    shell: shell,
                    editorOpenOn: { self?.editor?.profileID },
                    apply: { await self?.applyKillSwitch(to: $0) ?? .failed },
                )
                await network
            }
        }

        /// A new network-change or wake reassertion of the running tunnel is one more look. Ends when the task is cancelled.
        private static func observeNetworkEvents(shell: MacShellModel) async {
            for await trigger in Observations({ shell.watchTrigger }) {
                guard !Task.isCancelled else { return }
                guard trigger != nil else { continue }
                await shell.networkOrWakeObserved()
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
