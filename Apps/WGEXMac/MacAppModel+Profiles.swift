// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore
    import WGEXProfileStore
    import WGEXUI

    // MARK: - Editor and export

    /// A protection save was asked while a connect, switch or restart is in flight; it waits.
    // swiftformat:disable:next redundantInternal
    internal struct ProtectionSaveDeferred: Error {}

    public extension MacAppModel {
        /// Create Empty Tunnel (SPEC 6.1, DEC-088): the editor opens on a new tunnel with a generated key pair, as the official
        /// app does; a name and Save store it, and a missing address or server blocks only activation.
        func openNewProfile() {
            let editor = ProfileEditorModel(featureFlags: shell.preferences.flags, allowsIncomplete: true)
            editor.generateKeypair()
            // The generated pair is the new tunnel's starting point, not an edit: Cancel closes without asking.
            editor.markSaved()
            self.editor = editor
        }

        func openEditor() {
            guard let selected = shell.selectedProfile else { return }
            Task {
                do {
                    // A protection save may land while the keys load: the editor opens on what is stored when it is ready.
                    await waitForProtectionSaves()
                    // Another copy of WGEX changed the tunnel: opening it here is the review that lifts the conflict.
                    if let reloaded = await shell.daemonHooks.reloadConflicted?(selected.id),
                       let index = shell.profiles.firstIndex(where: { $0.id == reloaded.id })
                    {
                        shell.profiles[index] = reloaded
                    }
                    let profile = shell.profiles.first { $0.id == selected.id } ?? selected
                    let secrets = try await storedSecrets(profile)
                    let opened = try ProfileEditorModel(
                        profile: profile, secrets: secrets, featureFlags: shell.preferences.flags, allowsIncomplete: true,
                    )
                    if !profile.hooks.isEmpty {
                        switch await shell.hooksConsent(profile.id) {
                        case let .known(hash): opened.hookConsentedHash = hash
                        case .unknown: opened.hookConsentUnknown = true
                        }
                    }
                    editor = opened
                } catch { shell.reportError(error) }
            }
        }

        func closeEditor() {
            let quits = editor?.quitsAfterDiscard == true
            editor = nil
            if quits {
                quit()
            }
        }

        func closeExport() {
            exportModel?.cancel(); exportModel = nil
        }

        /// Saves public fields, startup policy and all keys before the editor marks the draft saved. The active profile is edited
        /// as the official app's `modify` does: the save commits first (a save that fails half-way rolls back to the old profile,
        /// still running), then a changed tunnel is restarted in place. Startup options of another profile wait for an idle tunnel.
        func saveEditor(_ profile: TunnelProfile, secrets: borrowing ParsedSecrets) async throws {
            guard !shell.hostGuarded else { throw ServiceError.hostGuard }
            // An app save of the kill switch may be in flight: wait for it, then take its value unless this edit changed it.
            await waitForProtectionSaves()
            let profile = reloadingSavedKillSwitch(profile)
            let hookEditor = editor
            let previous = shell.profiles.first { $0.id == profile.id }
            let option = MacStartupOption(options: profile.macOptions)
            // An incomplete tunnel has nothing to start or arm (DEC-088); the editor already refuses these choices.
            guard shell.canActivate(profile) || (option == .off && !shell.isOnDemandConfigured(profile)) else {
                throw ConfigValidationError(diagnostics: [
                    ConfigDiagnostic(severity: .error, code: .unsupportedSetting, message: MacStrings.incompleteTunnelOptions),
                ])
            }
            let running = shell.isRunningTunnel(profile.id)
            if (previous?.macOptions ?? MacProfileOptions()) != profile.macOptions {
                guard shell.status.phase == .idle || running else { throw TunnelError.anotherTunnelActive }
                try shell.checkStartup(option)
            }
            let keysChanged = running ? await keysDiffer(previous, from: secrets) : false
            let armed = running && shell.isOnDemandArmed(profile.id)
            do {
                var restarts = false
                let saved = try await repository.save(profile, secrets: secrets, previous: previous) { saved in
                    // The daemon takes the edit before startup changes, which roll themselves back if they fail.
                    restarts = running && (keysChanged || Self.tunnelChanged(from: previous, to: saved))
                    if restarts { try await self.shell.installRunningEdit(saved) }
                    try await self.withdrawHooksConsent(hookEditor, of: saved.id)
                    if previous?.macOptions != saved.macOptions {
                        var startupProfile = saved
                        startupProfile.macOptions = previous?.macOptions ?? MacProfileOptions()
                        try await self.shell.persistStartup(startupProfile, option: option)
                    }
                }
                if let index = shell.profiles.firstIndex(where: { $0.id == saved.id }) {
                    shell.profiles[index] = saved
                } else {
                    shell.profiles.append(saved)
                    shell.selectedProfileID = saved.id
                    shell.tunnelAddedOutsideMigration(saved.id)
                }
                // An edit of the open tunnel keeps the window on it.
                if shell.selectedProfileID == saved.id {
                    shell.selectByAction(saved.id)
                }
                editor = nil
                await applyHookRequest(of: hookEditor, to: saved)
                if restarts {
                    await shell.restartRunningTunnel(saved, rearming: armed)
                } else {
                    await resendReplacedKeys(saved, previous: previous)
                }
                await onDemandAfterSave(saved, previous: previous)
            } catch { shell.reportError(error); throw error }
        }

        /// A replaced key has a fresh reference (keys are copy-on-write), so the documents tell whether the service still holds
        /// old ones for a tunnel it starts without the app.
        private func resendReplacedKeys(_ saved: TunnelProfile, previous: TunnelProfile?) async {
            guard let previous, previous.secrets != saved.secrets else { return }
            await shell.resendKeys(of: saved)
        }

        /// Hooks the person has just turned off must not run again, least of all in the restart of an edit. When the service cannot
        /// withdraw them, the save fails and everything stays as it was. It comes after the install, so that an edit the service
        /// refuses changes no consent.
        private func withdrawHooksConsent(_ editor: ProfileEditorModel?, of id: UUID) async throws {
            guard let editor, editor.profileID == id, editor.hooksRevokeRequested else { return }
            try await shell.revokeHooksConsent(id)
        }

        /// The consent asked for in the editor, carried out once its tunnel is saved: it needs the administrator prompt for the
        /// saved text. A refused or cancelled prompt leaves hooks off and says so; the save itself stands.
        internal func applyHookRequest(of editor: ProfileEditorModel?, to saved: TunnelProfile) async {
            guard let editor, editor.profileID == saved.id else { return }
            guard editor.hookChoice == .runAnyway, saved.hooksConsentHash != nil else { return }
            do { try await shell.grantHooksConsent(saved) } catch { shell.reportError(error) }
        }

        /// "Run anyway" chosen in the import review: consent for the saved tunnel's exact hook text, after the administrator
        /// prompt. The tunnel is already added; a refused or cancelled prompt leaves its hooks off and is reported.
        internal func applyImportHookChoice(_ review: ImportReviewModel, to saved: TunnelProfile) async {
            guard review.hookChoice == .runAnyway, saved.hooksConsentHash != nil else { return }
            do { try await shell.grantHooksConsent(saved) } catch { shell.reportError(error) }
        }

        /// Saves a changed protection setting straight through the repository, with the stored keys and the same running-tunnel
        /// handling as an edit, but without the editor: an open editor (on this or any tunnel) is neither closed nor read.
        func saveProtection(_ profile: TunnelProfile) async throws {
            guard !shell.hostGuarded else { throw ServiceError.hostGuard }
            // A save restarts a running tunnel: never while a connect, switch or restart is in flight (the caller looked once,
            // but a self-test or an editor save may have taken minutes since).
            guard !shell.busy, shell.pendingAction == nil, !shell.isConnectionRequestInFlight, !importSaving else {
                throw ProtectionSaveDeferred()
            }
            protectionSavesInFlight += 1
            defer { protectionSaveFinished() }
            let previous = shell.profiles.first { $0.id == profile.id }
            let secrets = try await storedSecrets(profile)
            let running = shell.isRunningTunnel(profile.id)
            let armed = running && shell.isOnDemandArmed(profile.id)
            do {
                let saved = try await repository.save(profile, secrets: secrets, previous: previous) { saved in
                    if running { try await self.shell.installRunningEdit(saved) }
                }
                if let index = shell.profiles.firstIndex(where: { $0.id == saved.id }) {
                    shell.profiles[index] = saved
                }
                if running { await shell.restartRunningTunnel(saved, rearming: armed) }
            } catch { shell.reportError(error); throw error }
        }

        private func protectionSaveFinished() {
            protectionSavesInFlight -= 1
            guard protectionSavesInFlight == 0 else { return }
            let waiting = protectionSaveWaiters
            protectionSaveWaiters = []
            for waiter in waiting { waiter.resume() }
        }

        /// Waits until no protection save is writing.
        func waitForProtectionSaves() async {
            guard protectionSavesInFlight > 0 else { return }
            await withCheckedContinuation { protectionSaveWaiters.append($0) }
        }

        /// The kill switch is the one setting the app saves behind an open editor. An editor whose copy predates that save and
        /// whose user did not touch the kill switch takes the saved value, so its own save cannot turn blocking back off.
        func reloadingSavedKillSwitch(_ profile: TunnelProfile) -> TunnelProfile {
            guard let editor, editor.profileID == profile.id,
                  let stored = shell.profiles.first(where: { $0.id == profile.id }),
                  profile.protection.killSwitch == editor.openedKillSwitch,
                  stored.protection.killSwitch != editor.openedKillSwitch else { return profile }
            var reloaded = profile
            reloaded.protection.killSwitch = stored.protection.killSwitch
            return reloaded
        }

        /// Whether a saved profile runs differently: the official app restarts when its tunnel configuration changed, which
        /// excludes on-demand rules. WGEX also leaves out what the running tunnel never reads (name, startup, retained text).
        static func tunnelChanged(from previous: TunnelProfile?, to saved: TunnelProfile) -> Bool {
            guard let previous else { return true }
            return previous.interface != saved.interface || previous.peers != saved.peers || previous.secrets != saved.secrets
                || previous.transport != saved.transport || previous.protection != saved.protection
                || previous.exclusions != saved.exclusions
        }

        /// Whether the editor's keys differ from the stored ones under the same references; unreadable counts as changed.
        // swiftformat:disable:next redundantInternal
        internal func keysDiffer(_ previous: TunnelProfile?, from secrets: borrowing ParsedSecrets) async -> Bool {
            guard let previous, let stored = try? await storedSecrets(previous),
                  Set(stored.references.keys) == Set(secrets.references.keys) else { return true }
            for reference in secrets.references.keys {
                let same = try? secrets.withKey(reference) { new in
                    try stored.withKey(reference) { old in new.elementsEqual(old) }
                }
                guard same == true else { return true }
            }
            return false
        }

        /// ADR-030 sections 3 and 6: a rule that lists networks asks for Location now; a rule introduced on a profile that is
        /// up arms it, as the official app's `modify` does. The save itself has already succeeded, so a refusal only reports.
        func onDemandAfterSave(_ saved: TunnelProfile, previous: TunnelProfile?) async {
            onDemandRelay?.profileWillBeSavedOrArmed(saved)
            guard shell.activeProfileID == saved.id, shell.isOnDemandConfigured(saved), !shell.isOnDemandArmed(saved.id),
                  !(previous.map(shell.isOnDemandConfigured) ?? false) else { return }
            await shell.setOnDemand(true, for: saved)
        }

        /// The connected Wi-Fi network for the editor's "Add connected network"; asks for Location when undecided.
        func connectedNetwork() async -> ConnectedNetworkReading {
            await onDemandRelay?.connectedNetwork() ?? .notAssociated
        }

        func openExport() {
            guard let profile = shell.selectedProfile else { return }
            Task {
                do {
                    let secrets = try await storedSecrets(profile)
                    exportModel = ExportModel(profile: profile, secrets: secrets)
                } catch { shell.reportError(error) }
            }
        }

        // swiftformat:disable:next redundantInternal
        internal func storedSecrets(_ profile: TunnelProfile) async throws -> ParsedSecrets {
            let entries: [(SecretRef, SecretID.Kind)] = [(profile.secrets.privateKey, .privateKey)]
                + profile.secrets.presharedKeys.values.map { ($0, .presharedKey) }
            var bytes = try SecretBytes(zeroedCount: entries.count * 32)
            var references: [SecretRef: Range<Int>] = [:]
            for (index, entry) in entries.enumerated() {
                guard case let .daemonStore(id) = entry.0 else { throw SecretStoreError.unavailable }
                let key = try await secretStore.load(SecretID(profileID: profile.id, kind: entry.1, id: id))
                try key.copyBytes(into: &bytes, at: index * 32)
                references[entry.0] = (index * 32) ..< (index * 32 + 32)
            }
            return try ParsedSecrets(bytes: bytes, references: references)
        }
    }

    public extension MacAppModel {
        @discardableResult
        func confirmImport(
            _ profile: TunnelProfile, secrets: borrowing ParsedSecrets, connect: Bool, replacing: UUID?,
        ) throws -> Task<Void, Never> {
            guard !shell.hostGuarded else { throw ServiceError.hostGuard }
            guard shell.canSelectProfile, !importSaving else { throw MacWorkflowError.operationInProgress }
            // Replacing the running profile saves the new configuration, then restarts it in place like an edit.
            let running = replacing.map(shell.isRunningTunnel) ?? false
            let armed = running && replacing.map(shell.isOnDemandArmed) == true
            let previous = shell.profiles.first { $0.id == (replacing ?? profile.id) }
            var saved = try importedProfile(profile, replacing: replacing, keepingRulesOf: replacing == nil ? nil : previous)
            let packed = try MacImportKeyPack(profile: profile, secrets: secrets)
            importSaving = true
            importErrorMessage = nil
            let reviewed = importReviews.first
            reviewed?.markSaving()
            return Task {
                defer { importSaving = false }
                do {
                    let secrets = try packed.secrets()
                    saved = try await repository.save(saved, secrets: secrets, previous: previous) { saved in
                        if running {
                            try await self.shell.installRunningEdit(saved)
                        }
                    }
                    storeImported(saved)
                    if let reviewed {
                        await applyImportHookChoice(reviewed, to: saved)
                        importDidAdd(reviewed, as: saved.name, id: saved.id)
                    }
                    if !importReviews.isEmpty {
                        importReviews.removeFirst()
                    }
                    refreshReviewedProfiles()
                    if importReviews.isEmpty, !offerTrashForAddedSources() {
                        importing = false
                    }
                    if running {
                        await shell.restartRunningTunnel(saved, rearming: armed)
                    } else {
                        await resendReplacedKeys(saved, previous: previous)
                    }
                    if !running, connect {
                        await connectUnlessSetupOpen()
                    }
                } catch {
                    importErrorMessage = MacAppErrorCopy.resolve(error).message
                    reviewed?.markFailed(importErrorMessage ?? MacStrings.importCouldNotBeCompletedTry)
                    shell.reportError(error)
                }
            }
        }

        /// A saved import replaces its row in the list or is appended, and becomes the selection.
        private func storeImported(_ saved: TunnelProfile) {
            if let index = shell.profiles.firstIndex(where: { $0.id == saved.id }) {
                shell.profiles[index] = saved
            } else {
                shell.profiles.append(saved)
            }
            shell.selectByAction(saved.id)
        }

        /// Every open review compares against the current list of tunnels.
        private func refreshReviewedProfiles() {
            for review in importReviews {
                review.existingProfiles = shell.profiles
            }
        }

        /// "Add and Activate" connects, except while the migration is open: the official tunnel may still be on, and the
        /// turn-off check comes first.
        private func connectUnlessSetupOpen() async {
            guard !setupImportHolds else { return }
            await shell.toggleConnection()
        }

        /// Add All (SPEC 6.2): saves every reviewed configuration without errors under a unique name, one after another; the
        /// ones with errors are left out (the list names them). Keys are copied out of each review before the first save. Each
        /// review leaves the list as soon as its tunnel is saved, so after a failure a second Add All retries only what failed;
        /// a review whose tunnel is already in the list is never saved again. `only` limits the saves to the ticked reviews
        /// (DEC-110 item 21); once every ticked one is saved the sheet closes and the unticked ones are dropped.
        @discardableResult
        func confirmAllImports(only selected: [ImportReviewModel]? = nil) -> Task<Void, Never>? {
            guard !shell.hostGuarded else { shell.reportError(ServiceError.hostGuard); return nil }
            guard shell.canSelectProfile, !importSaving else { return nil }
            var staged: [(ImportReviewModel, TunnelProfile, MacImportKeyPack)] = []
            var known = shell.profiles
            let atStart = importReviews
            let chosen = importReviews.filter { review in selected?.contains { $0 === review } ?? true }
            for review in chosen where review.canImport && !shell.profiles.contains(where: { $0.id == review.profile.id }) {
                review.confirm { profile, secrets in
                    var profile = profile
                    profile.name = MacImportNaming.unique(profile.name, among: known)
                    let saved = try importedProfile(profile, replacing: nil, keepingRulesOf: nil)
                    try staged.append((review, saved, MacImportKeyPack(profile: profile, secrets: secrets)))
                    known.append(saved)
                }
            }
            guard !staged.isEmpty else { return nil }
            importSaving = true
            importErrorMessage = nil
            for (review, _, _) in staged {
                review.markSaving()
            }
            return Task {
                defer { importSaving = false }
                for (review, profile, pack) in staged {
                    do {
                        let secrets = try pack.secrets()
                        let saved = try await repository.save(profile, secrets: secrets, previous: nil)
                        storeImported(saved)
                        await applyImportHookChoice(review, to: saved)
                        importDidAdd(review, as: saved.name, id: saved.id)
                        importReviews.removeAll { $0 === review }
                    } catch {
                        importErrorMessage = MacAppErrorCopy.resolve(error).message
                        review.markFailed(importErrorMessage ?? MacStrings.importCouldNotBeCompletedTry)
                        shell.reportError(error)
                    }
                }
                refreshReviewedProfiles()
                // Only reviews with errors or unticked ones left: the list named them and they are not added.
                if !importReviews.contains(where: { review in review.canImport && chosen.contains { $0 === review } }) {
                    // The unticked and blocked ones go with the sheet; nothing added since the save began is touched.
                    importReviews.removeAll { review in atStart.contains { $0 === review } }
                    if !offerTrashForAddedSources() {
                        importing = false
                    }
                }
            }
        }

        /// The profile an import saves, under the id of the profile it replaces. On-demand rules are not part of the official
        /// app's tunnel configuration, so its `modify` keeps them: a file without rules that replaces a profile keeps that
        /// profile's rules, running or not, and an armed profile stays armed. A file carries no startup options and an
        /// import never runs the startup transaction, so the replaced profile's options are kept: the saved document then
        /// agrees with the login item and the daemon's boot intent, which the replacement leaves as they were. The reserved id
        /// is refused before anything is saved (M08-T19e). A file has no kill switch or always-on Lockdown either (the official
        /// format cannot express them, so an imported profile decodes as off), so a replacement carries the replaced
        /// profile's two flags over: importing a newer config never silently drops protection the user had turned on.
        // swiftformat:disable:next redundantInternal
        internal func importedProfile(
            _ profile: TunnelProfile, replacing: UUID?, keepingRulesOf previous: TunnelProfile?,
        ) throws -> TunnelProfile {
            let id = replacing ?? profile.id
            guard id != TunnelProfile.reservedID else { throw TunnelError.invalidConfiguration(.invalidProfile) }
            let replaced = replacing.flatMap { old in shell.profiles.first { $0.id == old } }
            var saved = profile.importedCopy(id: id, macOptions: replaced?.macOptions ?? profile.macOptions)
            // The imported file's text (keys as placeholders) is kept, so the tunnel exports as the file it came from.
            saved.original = profile.original
            if let replaced {
                saved.protection.killSwitch = replaced.protection.killSwitch
                saved.protection.alwaysOnLockdown = replaced.protection.alwaysOnLockdown
            }
            if let previous, !shell.isOnDemandConfigured(saved) {
                saved.onDemand = previous.onDemand
            }
            return saved
        }

        /// Disk refreshes preserve edits, imports and removals committed while the read was suspended.
        static func mergeProfiles(loaded: [TunnelProfile], baseline: [TunnelProfile], current: [TunnelProfile]) -> [TunnelProfile] {
            let before = Dictionary(baseline.map { ($0.id, $0) }, uniquingKeysWith: { _, latest in latest })
            let disk = Dictionary(loaded.map { ($0.id, $0) }, uniquingKeysWith: { _, latest in latest })
            let currentIDs = Set(current.map(\.id))
            return current.compactMap { profile in
                if before[profile.id] != profile {
                    return profile
                }
                return disk[profile.id]
            } + loaded.filter { !currentIDs.contains($0.id) && before[$0.id] == nil }
        }
    }

    public extension MacAppModel {
        /// Whatever reconcile could not finish stays listed in the window until a retry or a later pass completes it. The
        /// Retry action runs one reconcile pass and reports what is still pending; a row only exists after this has run.
        func installShellHooks() {
            installMigrationScanner()
            installFirstConnectSelfTest()
            startUpdates()
            repository.operationEnded = { [weak self] in self?.refreshPendingRepairs() }
        }

        func refreshPendingRepairs() {
            shell.retryRepairs = { [repository] in
                guard !repository.isBusy else { throw MacWorkflowError.operationInProgress }
                try await repository.reconcile()
                return try repository.pendingRepairs()
            }
            shell.readRepairs = { [repository] in try? repository.pendingRepairs() }
            if let pending = try? repository.pendingRepairs() { shell.showPendingRepairs(pending) }
        }
    }

#endif
