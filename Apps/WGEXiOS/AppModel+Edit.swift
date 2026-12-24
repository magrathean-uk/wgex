// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import NetworkExtension
import Observation
import SwiftUI
import WGEXAppComposition
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI
#if DEBUG || WGEX_LAB_BUILD
    import WGEXTesting
#endif

/// Editing a tunnel: opening the editor, saving through the repository, and the Protection page.
internal extension AppModel {
    func openEditor(_ profile: TunnelProfile) async {
        do {
            let packed = try await secretComposition.load(profile)
            editor = try ProfileEditorModel(
                profile: profile, secrets: packed,
                publicKeysInUse: Set(profiles.filter { $0.id != profile.id }.map(\.interface.publicKey)),
                allowsIncomplete: true,
            )
        } catch SecretStoreError.notFound where usesFakeBackend {
            report("The keys of this tunnel are unavailable. Import the tunnel again.", about: profile.id)
        } catch { report("The keys of this tunnel are unavailable.", about: profile.id) }
    }

    func saveEditor(_ profile: TunnelProfile, secrets: borrowing ParsedSecrets) async throws {
        let saved = try ProfileEditorModel(profile: profile, secrets: secrets, allowsIncomplete: true)
        guard !isBusy else {
            throw EditorSaveRejected(message: IOSEditFeedback.busy)
        }
        // The editor waits for the real outcome, so its draft is marked saved only after persistence succeeded.
        let outcome: EditOutcome = await withCheckedContinuation { continuation in
            let gate = EditGate(continuation)
            editGate = gate
            Task { await gate.resolve(commitEdit(profile, model: saved)) }
        }
        editGate = nil
        switch outcome {
        case .saved:
            return
        case let .notSaved(message):
            // The editor shows this; the page behind it need not repeat it.
            operationMessage = nil
            throw EditorSaveRejected(message: message)
        case let .unconfirmed(message):
            throw EditorSaveUnconfirmed(message: message)
        }
    }

    /// Saves an edit and waits for the backend to apply it. Progress on a running tunnel ends only on installation,
    /// a reported failure or interruption, or the safety deadline. Failed on-demand activation remains pending for retry.
    /// A save that is still unresolved when the deadline passes is reported again, naming the tunnel, when it returns.
    @discardableResult
    func commitEdit(_ profile: TunnelProfile, model saved: ProfileEditorModel) async -> EditOutcome {
        guard await endPauseForLockdown(profile.protection, on: profile.id) else { return .notSaved(IOSEditFeedback.busy) }
        isBusy = true
        operationMessage = nil
        // The name the list shows, which the saved profile still has if this edit fails; the new name only once it is saved.
        let listedName = profiles.first { $0.id == profile.id }?.name ?? profile.name
        let submitting = editor
        let token = isTunnelOn(profile.id) ? beginApply(profile.id) : nil
        if token != nil {
            editor?.noteApplying()
        }
        defer {
            if let token {
                abandonedEdits.remove(token)
            }
            isBusy = false
        }
        do {
            let previous = try await storedProfile(profile.id)
            let stored = try await persistEdit(profile, model: saved, previous: previous, running: token != nil)
            markOlderSession(stored.id)
            // A new policy arms or disarms the manager. Existing policies only retry pending activation, so an ordinary
            // save never re-arms a tunnel the user turned off.
            let policyEdited = previous.map { Self.changesArming(from: $0, to: stored) }
                ?? (IOSOnDemandForm(policy: stored.onDemand).isEnabled || stored.protection.alwaysOnLockdown)
            await adoptSaved(stored, replacing: profile.id)
            let abandoned = token.map { abandonedEdits.contains($0) } ?? false
            // Only the editor that submitted this edit closes, and only while its wait is still open; a newer draft or
            // another tunnel's editor stays as it is.
            if !abandoned, editor === submitting {
                editor = nil
            }
            // A tunnel to finish has no configuration to arm; the save that completes it arms what was chosen before.
            let finished = previous?.isComplete == false
                && (IOSOnDemandForm(policy: stored.onDemand).isEnabled || stored.protection.alwaysOnLockdown)
            let needsActivation = stored.isComplete && (policyEdited || finished || pendingOnDemandActivation.contains(stored.id))
            let onDemandMessage = needsActivation ? await settleOnDemandEdit(stored.id) : nil
            if let token {
                if abandonedEdits.contains(token) {
                    report(IOSEditFeedback.savedAfterWaiting(stored.name), about: stored.id)
                } else {
                    finishApply(token, message: nil)
                }
            }
            if let onDemandMessage {
                report(onDemandMessage, about: stored.id)
            }
            return .saved
        } catch {
            return failedEdit(error, of: profile.id, token: token, listedName: listedName)
        }
    }

    /// True when a save must arm or disarm the manager: the on-demand options differ, or always-on lockdown, which compiles into
    /// the on-demand rules, was turned on. Turning lockdown off only disarms, when no rule is left; with rules left the manager
    /// stays as it is, so a tunnel the person switched off is not armed by it.
    static func changesArming(from old: TunnelProfile, to new: TunnelProfile) -> Bool {
        if old.onDemand != new.onDemand {
            return true
        }
        let before = ProtocolConfigurationBuilder.build(old, platform: .iOS).onDemandRules
        let after = ProtocolConfigurationBuilder.build(new, platform: .iOS).onDemandRules
        let lockdownEnded = old.protection.alwaysOnLockdown && !new.protection.alwaysOnLockdown
        return before != after && (!lockdownEnded || after.isEmpty)
    }

    /// Marks the tunnel as waiting for a restart when the save just made found it coming up or going down: its session read the
    /// earlier protection flags, and the system's configuration already holds the new ones, so nothing later would notice.
    private func markOlderSession(_ id: UUID) {
        guard applied.takeOlderSession(id) else { return }
        applied.pending.insert(id)
        persistPending()
    }

    /// Puts the saved profile in the list (the first save of a new profile adds it) and follows its protection.
    private func adoptSaved(_ stored: TunnelProfile, replacing id: UUID) async {
        if let index = profiles.firstIndex(where: { $0.id == id }) {
            profiles[index] = stored
        } else {
            // Create from scratch: the first save adds the new profile.
            profiles.append(stored)
            selectedProfileID = stored.id
            await savePreferences()
        }
        if selectedProfileID == id {
            protection = stored.protection
        }
    }

    /// The outcome of an edit that threw, reported on the apply it was waiting on or on the page.
    private func failedEdit(_ error: any Error, of id: UUID, token: Int?, listedName: String) -> EditOutcome {
        // The journalled repository rolls back on every error it throws, cancellation included, so none of them leaves an
        // edit saved: the outcome is "not saved", named by the list.
        let rolledBack = profileRepository != nil
        let message = Self.editFailureMessage(for: error, name: listedName, rolledBack: rolledBack)
        let outcome: EditOutcome = rolledBack || Self.isRejection(error) ? .notSaved(message) : .unconfirmed(message)
        if let token {
            let abandoned = abandonedEdits.contains(token)
            finishApply(token, message: message)
            if abandoned, case .notSaved = outcome {
                // The wait already reported "not confirmed"; the late result now says what became of the edit.
                report(message, about: id)
            }
        } else {
            report(message, about: id)
        }
        return outcome
    }

    /// The message for a failed edit, naming the tunnel by its list name. On the repository path a cancelled or timed-out
    /// install was rolled back, so it says "not saved"; elsewhere it stays "not confirmed". A reconnect failure and other
    /// rejections keep their own text.
    static func editFailureMessage(for error: any Error, name: String, rolledBack: Bool) -> String {
        if rolledBack, !isRejection(error) {
            return IOSEditFeedback.notSavedAfterWaiting(name, reason: IOSEditFeedback.rolledBack)
        }
        return applyMessage(for: error, name: name)
    }

    /// An error that is a plain failure to save, not an interruption of the install.
    static func isRejection(_ error: any Error) -> Bool {
        switch error {
        case TunnelError.cancelled, is CancellationError, TunnelError.timedOut: false
        default: true
        }
    }

    /// Saves one tunnel's protection policy by its own identity; the selected or running tunnel is not involved. The
    /// change goes through the journalled save that keeps the keys and is written to the system's VPN configuration at once,
    /// running or not, so a start by anyone reads it. A running tunnel keeps the settings it started with until it restarts,
    /// which `restartTunnel` does on request; the page says so for as long as that is true.
    func saveProtection(_ policy: ProtectionPolicy, for id: UUID) async -> Bool {
        guard await endPauseForLockdown(policy, on: id) else { return false }
        guard !isBusy else {
            report(IOSEditFeedback.busy, about: id)
            return false
        }
        guard profilesUnavailable == nil, let listed = profiles.first(where: { $0.id == id }) else {
            report("Protection settings could not be saved.", about: id)
            return false
        }
        isBusy = true
        defer { isBusy = false }
        let written: (previous: TunnelProfile, stored: TunnelProfile, marked: Bool)
        do { written = try await writeProtection(policy, for: id) }
        catch {
            report("Protection settings for “\(listed.name)” could not be saved.", about: id)
            return false
        }
        if let index = profiles.firstIndex(where: { $0.id == id }) {
            profiles[index].protection = written.stored.protection
        }
        if selectedProfileID == id {
            protection = written.stored.protection
        }
        var message = written.marked ? nil : "Settings could not be saved."
        // Always-on lockdown compiles into the on-demand rules: a change to them arms or disarms the manager.
        if written.stored.isComplete, Self.changesArming(from: written.previous, to: written.stored),
           let onDemandMessage = await settleOnDemandEdit(id)
        {
            message = onDemandMessage
        }
        report(message, about: id)
        return true
    }

    /// Lockdown is never paused: saving it on while a window is open on this tunnel ends the window first. False when the
    /// window could not be ended, and nothing is to be saved.
    private func endPauseForLockdown(_ policy: ProtectionPolicy, on id: UUID) async -> Bool {
        guard policy.alwaysOnLockdown, applied.signInPause?.profileID == id else { return true }
        await endSignInPause(restart: false)
        return applied.signInPause == nil
    }

    /// The journalled save and system write of one tunnel's protection, with its pending mark. `marked` is false when the mark
    /// could not be written to the shell file.
    private func writeProtection(
        _ policy: ProtectionPolicy, for id: UUID,
    ) async throws -> (previous: TunnelProfile, stored: TunnelProfile, marked: Bool) {
        let running = isTunnelOn(id)
        // The stored document is the base, so nothing the in-memory copy lacks is written back.
        guard let previous = try await storedProfile(id) else { throw ProfileStoreError.notFound }
        var updated = previous
        updated.protection = policy
        // Validated exactly as an install is, also while the tunnel runs: a policy the provider would refuse at every
        // start is never saved.
        // A tunnel to finish is held to what a draft may be stored with.
        let diagnostics = updated.isComplete ? updated.validate() : updated.storageDiagnostics()
        guard !diagnostics.contains(where: { $0.severity == .error }) else {
            throw TunnelError.invalidConfiguration(.invalidProfile)
        }
        // The mark is written before the system is, while the app sees the tunnel on.
        let markedBefore = markBeforeWrite(id, changed: updated.protection != previous.protection, running: running)
        let stored: TunnelProfile, predates: Bool
        do { (stored, predates) = try await persistProtection(updated, previous: previous, whileRunning: running) }
        catch {
            withdrawMark(id, markedBefore: markedBefore)
            throw error
        }
        // An install says it too, for a tunnel that the system had coming up while this app did not know of it yet.
        let older = running || predates || applied.takeOlderSession(id)
        // A write that found the tunnel idle does not end the mark of an open Pause for Sign-In window.
        if older || applied.signInPause?.profileID != id {
            notePending(id, changed: stored.protection != previous.protection, sessionPredates: older)
        }
        if older, applied.pending.contains(id) {
            await recordMarkedSession(id)
        }
        // The mark goes to the shell file in this step, not with a later preference save.
        return (previous, stored, persistPending())
    }

    func closeEditor() {
        editor = nil
    }
}

/// How an editor save ended, as the open editor needs to know it.
internal enum EditOutcome: Equatable {
    case saved
    case notSaved(String)
    case unconfirmed(String)
}

internal final class EditGate {
    private var continuation: CheckedContinuation<EditOutcome, Never>?

    internal init(_ continuation: CheckedContinuation<EditOutcome, Never>) {
        self.continuation = continuation
    }

    internal func resolve(_ outcome: EditOutcome) {
        continuation?.resume(returning: outcome)
        continuation = nil
    }
}
