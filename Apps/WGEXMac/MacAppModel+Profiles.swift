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

    /// One tunnel of Add All, ready to save: its keys are copied out of the review, which may go away meanwhile.
    private struct StagedImport {
        fileprivate let review: ImportReviewModel
        fileprivate let profile: TunnelProfile
        fileprivate let keys: MacImportKeyPack
        /// The saved tunnel it replaces, and whether that one is running (and armed) and so restarts.
        fileprivate let previous: TunnelProfile?
        fileprivate let running: Bool
        fileprivate let armed: Bool
    }

    public extension MacAppModel {
        /// Create Empty Tunnel (SPEC 6.1, DEC-088): the editor opens on a new tunnel with a generated key pair, as the official
        /// app does; a name and Save store it, and a missing address or server blocks only activation.
        func openNewProfile() {
            // The Edit sheet would stay up with its unsaved edits gone: only closing it may drop them.
            guard editor == nil else { return }
            let editor = ProfileEditorModel(
                publicKeysInUse: Set(shell.profiles.map(\.interface.publicKey)),
                allowsIncomplete: true,
            )
            editor.generateKeypair()
            // The generated pair is the new tunnel's starting point, not an edit: Cancel closes without asking.
            editor.markSaved()
            self.editor = editor
        }

        /// File > Create Empty Tunnel (Command-N) works only while no sheet of the window is up, one with unsaved edits above all.
        var canCreateEmptyTunnel: Bool {
            editor == nil && !importing && exportModel == nil && !shell.showsOnboarding && !exportAllConfirming
                && !exportAllChoosingFile && !pendingEmptyTunnel && pendingSetupAction == nil
        }

        func openEditor() {
            guard let selected = shell.selectedProfile else { return }
            Task {
                do {
                    // A protection save may land while the keys load: the editor opens on what is stored when it is ready.
                    await waitForProtectionSaves()
                    await reloadListed(selected.id)
                    let profile = shell.profiles.first { $0.id == selected.id } ?? selected
                    let secrets = try await storedSecrets(profile)
                    let opened = try ProfileEditorModel(
                        profile: profile, secrets: secrets,
                        publicKeysInUse: Set(shell.profiles.filter { $0.id != profile.id }.map(\.interface.publicKey)),
                        allowsIncomplete: true,
                    )
                    if !profile.hooks.isEmpty {
                        switch await shell.hooksConsent(profile.id) {
                        case let .known(hash): opened.hookConsentedHash = hash
                        case .unknown: opened.hookConsentUnknown = true
                        }
                    }
                    // A new tunnel may have been opened while the keys loaded; its editor stays.
                    guard editor == nil else { return }
                    editor = opened
                } catch { shell.reportError(error) }
            }
        }

        /// Another copy of WGEX changed the tunnel: opening it here is the review that lifts the conflict, so the stored document
        /// takes the place of the listed one, unless that one changed meanwhile.
        private func reloadListed(_ id: UUID) async {
            let listed = shell.profiles.first { $0.id == id }
            var stored = await shell.daemonHooks.reloadConflicted?(id)
            if stored == nil {
                stored = try? await profileStore.load(id)
            }
            guard let current = stored, current != listed,
                  let index = shell.profiles.firstIndex(where: { $0.id == id }), shell.profiles[index] == listed else { return }
            shell.profiles[index] = current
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
            let hookEditor = editor
            // An app save of the kill switch may be in flight: wait for it, then take what the app saved and this edit left alone.
            await waitForProtectionSaves()
            let profile = reloadingAppChanges(profile)
            let previous = editedVersion(of: shell.profiles.first { $0.id == profile.id }, in: hookEditor)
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
                    try await self.changeStartup(of: saved, from: previous, to: option)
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

        /// The startup part of an editor save: the controller gets the earlier options as the ones to go back to.
        private func changeStartup(of saved: TunnelProfile, from previous: TunnelProfile?, to option: MacStartupOption) async throws {
            guard previous?.macOptions != saved.macOptions else { return }
            var startupProfile = saved
            startupProfile.macOptions = previous?.macOptions ?? MacProfileOptions()
            try await MacStartupController.$isSavingTunnel.withValue(true) {
                try await shell.persistStartup(startupProfile, option: option)
            }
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
            guard let editor, editor.profileID == saved.id, editor.hookChoice == .runAnyway, saved.hooksConsentHash != nil else { return }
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

        /// The app saves two settings behind an open editor: the kill switch, and a start-before-login choice it had to turn off.
        /// An editor whose copy predates such a save and whose user did not touch the setting takes the saved value, so its own
        /// save cannot turn blocking back off, or startup back on.
        func reloadingAppChanges(_ profile: TunnelProfile) -> TunnelProfile {
            guard let editor, editor.profileID == profile.id,
                  let stored = shell.profiles.first(where: { $0.id == profile.id }) else { return profile }
            var reloaded = profile
            if profile.protection.killSwitch == editor.openedKillSwitch {
                reloaded.protection.killSwitch = stored.protection.killSwitch
            }
            if turnedStartupOff(stored), profile.macOptions == editor.openedProfile.macOptions {
                reloaded.macOptions = stored.macOptions
            }
            return reloaded
        }

        private func turnedStartupOff(_ listed: TunnelProfile) -> Bool {
            shell.startupTurnedOff.contains(listed.id) && listed.macOptions == MacStartupOption.off.profileOptions
        }

        /// The version an edit replaces. A reload can put a newer document of another copy of WGEX in the list while the editor is
        /// open: the save must then name the version the person edited, so that it is refused as a conflict and not written over
        /// a change they never saw. What the app itself saved behind the editor is no conflict (`reloadingAppChanges`).
        private func editedVersion(of listed: TunnelProfile?, in editor: ProfileEditorModel?) -> TunnelProfile? {
            guard let listed, let editor, editor.profileID == listed.id else { return listed }
            var opened = editor.openedProfile
            opened.protection.killSwitch = listed.protection.killSwitch
            if turnedStartupOff(listed) {
                opened.macOptions = listed.macOptions
            }
            return opened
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
            guard shell.canSelectProfile, !importSaving, !awaitsSavedTunnels else { throw MacWorkflowError.operationInProgress }
            // Replacing the running profile saves the new configuration, then restarts it in place like an edit.
            let running = replacing.map(shell.isRunningTunnel) ?? false
            let armed = running && replacing.map(shell.isOnDemandArmed) == true
            let previous = shell.profiles.first { $0.id == (replacing ?? profile.id) }
            let imported = try importedProfile(profile, replacing: replacing, keepingRulesOf: replacing == nil ? nil : previous)
            let packed = try MacImportKeyPack(profile: profile, secrets: secrets)
            importSaving = true
            importErrorMessage = nil
            let reviewed = importReviews.first
            reviewed?.markSaving()
            return Task {
                let saved = await saveImport(imported, keys: packed, previous: previous, running: running, reviewed: reviewed)
                // The tunnel is saved or the reason is shown: the next import need not wait for the connection.
                importSaving = false
                guard let saved else { return }
                if running {
                    await shell.restartRunningTunnel(saved, rearming: armed)
                } else {
                    await resendReplacedKeys(saved, previous: previous)
                    if connect {
                        await connectUnlessSetupOpen()
                    }
                }
            }
        }

        /// The save of one reviewed tunnel and the list as it is afterwards. Nil when the save failed; the review says why.
        private func saveImport(
            _ profile: TunnelProfile, keys: MacImportKeyPack, previous: TunnelProfile?, running: Bool, reviewed: ImportReviewModel?,
        ) async -> TunnelProfile? {
            do {
                let secrets = try keys.secrets()
                let saved = try await repository.save(profile, secrets: secrets, previous: previous) { saved in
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
                return saved
            } catch {
                importErrorMessage = MacAppErrorCopy.resolve(error).message
                reviewed?.markFailed(importErrorMessage ?? MacStrings.importCouldNotBeCompletedTry)
                refreshReviewedProfiles()
                shell.reportError(error)
                return nil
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

        /// Every open review compares against the current list of tunnels. One that is saving keeps the list it was confirmed
        /// against, or its own tunnel would show as a duplicate of it; the end of the save brings it up to date if it stays.
        private func refreshReviewedProfiles() {
            for review in importReviews where review.saveState != .saving {
                review.refreshExisting(shell.profiles)
            }
        }

        /// "Add and Activate" connects, except while the migration is open: the official tunnel may still be on, and the
        /// turn-off check comes first.
        private func connectUnlessSetupOpen() async {
            guard !setupImportHolds else { return }
            await shell.toggleConnection()
        }

        /// Add All (SPEC 6.2): saves every reviewed configuration without errors, one after another, as `ImportBatchPlan` says: under
        /// a unique name, or over the saved tunnel chosen for it, with the rules of the single save. The ones with errors are left
        /// out (the list names them). Keys are copied out of each review before the first save. Each review leaves the list as
        /// soon as its tunnel is saved, so after a failure a second Add All retries only what failed; a review whose tunnel is
        /// already in the list is never saved again. `only` limits the saves to the ticked reviews (DEC-110 item 21); once every
        /// ticked one is saved the sheet closes and the unticked ones are dropped.
        @discardableResult
        func confirmAllImports(only selected: [ImportReviewModel]? = nil) -> Task<Void, Never>? {
            guard !shell.hostGuarded else { refuseImports(ServiceError.hostGuard); return nil }
            guard shell.canSelectProfile, !importSaving, !awaitsSavedTunnels else {
                refuseImports(MacWorkflowError.operationInProgress); return nil
            }
            let atStart = importReviews
            let chosen = importReviews.filter { review in selected?.contains { $0 === review } ?? true }
            let staged = stagedImports(chosen)
            guard !staged.isEmpty else { return nil }
            importSaving = true
            importErrorMessage = nil
            for item in staged {
                item.review.markSaving()
            }
            return Task {
                var restart: (profile: TunnelProfile, armed: Bool)?
                var replaced: [(saved: TunnelProfile, previous: TunnelProfile?)] = []
                for item in staged {
                    guard let saved = await saveStaged(item) else { continue }
                    if item.running { restart = (saved, item.armed) } else { replaced.append((saved, item.previous)) }
                }
                closeSavedBatch(chosen, listed: atStart)
                importSaving = false
                for item in replaced {
                    await resendReplacedKeys(item.saved, previous: item.previous)
                }
                if let restart {
                    await shell.restartRunningTunnel(restart.profile, rearming: restart.armed)
                }
            }
        }

        /// After Add All: the sheet closes, or asks about the files, unless a tunnel that was to be saved still waits for a retry.
        private func closeSavedBatch(_ chosen: [ImportReviewModel], listed: [ImportReviewModel]) {
            refreshReviewedProfiles()
            // Only reviews with errors or unticked ones left: the list named them and they are not added.
            guard !importReviews.contains(where: { review in review.canImport && chosen.contains { $0 === review } }) else { return }
            // The unticked and blocked ones go with the sheet; nothing added since the save began is touched.
            importReviews.removeAll { review in listed.contains { $0 === review } }
            if !offerTrashForAddedSources() {
                importing = false
            }
        }

        /// Add All that cannot start now says so in the sheet and in the window, as the single review's buttons do.
        private func refuseImports(_ error: any Error) {
            importErrorMessage = MacAppErrorCopy.resolve(error).message
            shell.reportError(error)
        }

        /// What Add All will save, in list order. A review whose keys cannot be copied keeps its place with its reason.
        private func stagedImports(_ chosen: [ImportReviewModel]) -> [StagedImport] {
            let unsaved = chosen.filter { review in review.canImport && !shell.profiles.contains { $0.id == review.profile.id } }
            let plan = ImportBatchPlan(unsaved, existing: shell.profiles) { _ in true }
            var staged: [StagedImport] = []
            for review in unsaved {
                guard let item = plan[review] else { continue }
                review.confirm { profile, secrets in
                    var profile = profile
                    profile.name = item.name
                    let previous = item.replacing.flatMap { id in shell.profiles.first { $0.id == id } }
                    let imported = try importedProfile(profile, replacing: item.replacing, keepingRulesOf: previous)
                    let running = item.replacing.map(shell.isRunningTunnel) ?? false
                    try staged.append(StagedImport(
                        review: review, profile: imported, keys: MacImportKeyPack(profile: profile, secrets: secrets),
                        previous: previous, running: running, armed: running && shell.isOnDemandArmed(imported.id),
                    ))
                }
            }
            return staged
        }

        /// One save of Add All. A failure stays with its review, and the others go on.
        private func saveStaged(_ item: StagedImport) async -> TunnelProfile? {
            do {
                let secrets = try item.keys.secrets()
                let saved = try await repository.save(item.profile, secrets: secrets, previous: item.previous) { saved in
                    // The daemon takes the edit inside the save; the restart follows once every tunnel is saved.
                    if item.running {
                        try await self.shell.installRunningEdit(saved)
                    }
                }
                storeImported(saved)
                await applyImportHookChoice(item.review, to: saved)
                importDidAdd(item.review, as: saved.name, id: saved.id)
                importReviews.removeAll { $0 === item.review }
                return saved
            } catch {
                importErrorMessage = MacAppErrorCopy.resolve(error).message
                item.review.markFailed(importErrorMessage ?? MacStrings.importCouldNotBeCompletedTry)
                shell.reportError(error)
                return nil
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
            shell.profilesChanged = { [weak self] in self?.refreshReviewedProfiles() }
            installMigrationScanner()
            installFirstConnectSelfTest()
            startUpdates()
            repository.operationEnded = { [weak self] in self?.refreshPendingRepairs() }
            repository.journalSetAside = { [weak self] in self?.shell.reportTransactionsSetAside() }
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
