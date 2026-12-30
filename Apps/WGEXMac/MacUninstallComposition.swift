// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
#if os(macOS)
    import AppKit
    import Foundation
    import WGEXCore
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    import WGEXProfileStore
    import WGEXUI

    /// The uninstall's production steps (M05-T10, DEC-037). `MacAppComposition.real` calls this with the XPC client, the admin
    /// grant and the two `ServiceController`s; tests call it with a stub transport, recording service operations and stores.
    /// Nothing here registers a service: both service steps only unregister, behind the controller's host guard.
    @MainActor
    internal enum MacUninstallComposition {
        internal static func steps(
            client: DaemonClient,
            permitted: Bool,
            authorize: @escaping @Sendable () async throws -> any SecureInstallGrant,
            daemonService: ServiceController,
            loginItem: ServiceController,
            repository: MacProfileRepository,
            persistence: MacPersistence,
            removeKeychainItems: @escaping () async throws -> Void,
            removePreferences: @escaping () -> Void,
            quit: @escaping () -> Void,
            memory: MacUninstallMemory = MacUninstallMemory(),
            resumeRequests: @escaping () -> Void = { MacCLIRequestServer.running?.resume() },
            removalWait: MacIdleWait = MacIdleWait(attempts: 20) { try await Task.sleep(for: .milliseconds(250)) },
        ) -> MacUninstallSteps {
            MacUninstallSteps(
                uninstallDaemon: { purge in
                    guard permitted else { throw ServiceError.hostGuard }
                    // Asked first: without a service there is nothing to authorise, and the right itself is the daemon's.
                    do { _ = try await client.connect() } catch DaemonError.disconnected where daemonService.currentStatus != .enabled {
                        throw MacUninstallProblem.serviceAbsent
                    }
                    // The grant stays alive until the daemon has verified the external form and replied.
                    let grant = try await authorize()
                    try await MacDaemonBridge.mapDaemonError(preservingCopy: true) {
                        do { try await client.uninstall(purgeState: purge, authorization: grant.externalForm) }
                        catch DaemonError.disconnected { throw MacUninstallProblem.resultUnknown }
                    }
                    withExtendedLifetime(grant) {}
                },
                unregisterDaemon: {
                    try await daemonService.unregisterIfRegistered()
                    // macOS's record can differ from what runs, for example after the app was moved or replaced.
                    guard await serviceIsGone(client, daemonService, wait: removalWait) else { throw MacUninstallProblem.serviceRemains }
                },
                unregisterLoginItem: { try await loginItem.unregisterIfRegistered() },
                removeAppData: {
                    // No preference write may land after the container is gone: refuse new ones, wait out the active one. The
                    // server of the command line's requests, whose folder is in there too, stops with them.
                    await persistence.suspendWrites()
                    try await repository.removeAll()
                    try await removeKeychainItems()
                    removePreferences()
                },
                pending: {
                    guard permitted, let progress = try? await client.statusTelemetry().uninstall else { return nil }
                    return MacPendingUninstall(
                        completed: progress.completed, purgeState: progress.purgeState, relaunched: progress.relaunched,
                    )
                },
                quit: quit,
                memory: memory,
                allowPreferenceWrites: {
                    persistence.resumeWrites()
                    resumeRequests()
                },
            )
        }

        /// Waits, bounded, until macOS lists no service and nothing answers any more. The client stays disconnected then.
        private static func serviceIsGone(_ client: DaemonClient, _ service: ServiceController, wait: MacIdleWait) async -> Bool {
            for attempt in 0 ..< wait.attempts {
                await client.disconnect()
                let registered = service.currentStatus == .enabled || service.currentStatus == .requiresApproval
                if !registered, await !answers(client) {
                    await client.disconnect()
                    return true
                }
                if attempt + 1 < wait.attempts {
                    try? await wait.pause()
                }
            }
            return false
        }

        /// Any reply counts, a refusal too: only a connection that nobody serves means that the service is gone.
        private static func answers(_ client: DaemonClient) async -> Bool {
            do {
                _ = try await client.connect()
                return true
            } catch DaemonError.disconnected { return false } catch { return true }
        }

        /// The unfinished uninstall in the app's own defaults, which the uninstall's last step deletes with everything else.
        internal static func defaultsMemory(_ defaults: UserDefaults = .standard) -> MacUninstallMemory {
            let key = "unfinishedUninstall"
            return MacUninstallMemory(
                load: { defaults.data(forKey: key).flatMap { try? JSONDecoder().decode(MacUninstallRecord.self, from: $0) } },
                save: { record in
                    if let record, let data = try? JSONEncoder().encode(record) {
                        defaults.set(data, forKey: key)
                    } else {
                        defaults.removeObject(forKey: key)
                    }
                },
            )
        }

        /// Quits once every sheet is gone: AppKit refuses to terminate while a window has a sheet attached, and the final
        /// screen's own sheet is still closing when Quit runs. A sheet that outlasts the wait is ended before terminating.
        /// Terminate itself is requested from the main run loop, never inline in this Task: `applicationShouldTerminate`
        /// answers `.terminateLater` and the flush replies from main-actor jobs, which cannot run while the job that called
        /// `terminate` is still on the main queue (M05-T17).
        @discardableResult
        internal static func terminateAfterSheets(
            sheetsOpen: @escaping @MainActor () -> Bool = { NSApplication.shared.windows.contains { $0.attachedSheet != nil } },
            endSheets: @escaping @MainActor () -> Void = endAttachedSheets,
            schedule: @escaping @MainActor (@escaping @MainActor () -> Void) -> Void = onMainRunLoop,
            terminate: @escaping @MainActor () -> Void = { NSApplication.shared.terminate(nil) },
            attempts: Int = 40,
        ) -> Task<Void, Never> {
            Task { @MainActor in
                await quitAfterSheets(
                    sheetsOpen: sheetsOpen, endSheets: endSheets, terminate: { schedule(terminate) }, attempts: attempts,
                )
            }
        }

        /// Quit from the app menu or the menu bar item. A sheet such as setup would keep AppKit from terminating and does not close
        /// by itself, so it is ended first. While a save is writing nothing is ended: its sheet closes when the save is done, and it
        /// gets ten seconds for that.
        internal static func quitFromMenu(saving: Bool) {
            if !saving {
                endAttachedSheets()
            }
            terminateAfterSheets(attempts: saving ? 200 : 40)
        }

        internal static func endAttachedSheets() {
            for window in NSApplication.shared.windows {
                if let sheet = window.attachedSheet {
                    window.endSheet(sheet)
                }
            }
        }

        /// The run-loop entry point: `body` runs from a main run-loop callout in the common modes, outside any Swift
        /// concurrency job, so a nested run loop it starts can still drain the main queue.
        internal static func onMainRunLoop(_ body: @escaping @MainActor () -> Void) {
            RunLoop.main.perform(inModes: [.common]) {
                MainActor.assumeIsolated { body() }
            }
        }

        /// Waits up to `attempts` turns of `interval` for the sheets to close, ends any that remain, then terminates.
        internal static func quitAfterSheets(
            sheetsOpen: () -> Bool, endSheets: () -> Void, terminate: () -> Void,
            attempts: Int = 40, interval: Duration = .milliseconds(50),
        ) async {
            var left = attempts
            while sheetsOpen(), left > 0 {
                left -= 1
                try? await Task.sleep(for: interval)
            }
            if sheetsOpen() {
                endSheets()
            }
            terminate()
        }

        /// The simulation's app data: its container only, with preference writes stopped first as in `steps`.
        internal static func simulationRemoval(
            _ persistence: MacPersistence, _ repository: MacProfileRepository,
        ) -> () async throws -> Void {
            {
                await persistence.suspendWrites()
                try await repository.removeAll()
            }
        }

        /// The keychain composition removes every item of this build, orphans included; the file and memory stores live
        /// under the container or in memory and need nothing more.
        internal static func keychainRemoval(_ store: any SecretStore) -> () async throws -> Void {
            guard let keychain = store as? KeychainSecretStore else { return {} }
            return { try await keychain.deleteAll() }
        }

        /// The app's own defaults domain (window and scene state); its preferences file lives in the container.
        internal static func removeDefaults() {
            guard let domain = Bundle.main.bundleIdentifier else { return }
            UserDefaults.standard.removePersistentDomain(forName: domain)
        }
    }

    internal extension MacAppModel {
        /// Quit WGEX, from the app menu and the menu bar item. An editor with unsaved changes asks first, in its own sheet, and
        /// Discard Changes goes on quitting; false then, so the caller can bring the window forward. `end` gets whether a save is
        /// writing.
        @discardableResult
        func quit(end: @escaping @MainActor (Bool) -> Void = { MacUninstallComposition.quitFromMenu(saving: $0) }) -> Bool {
            let saving = editor?.isSaving == true || importSaving
            if let editor, !saving, editor.isDirty || editor.hasUnsavedText {
                editor.quitsAfterDiscard = true
                editor.showsDiscardConfirmation = true
                return false
            }
            shell.quit { end(saving) }
            return true
        }
    }
#endif
