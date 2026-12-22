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
            editor = try ProfileEditorModel(profile: profile, secrets: packed, featureFlags: featureFlags)
        } catch SecretStoreError.notFound where usesFakeBackend {
            operationMessage = "Profile keys are unavailable. Import the profile again."
        } catch { operationMessage = "Profile keys are unavailable." }
    }

    func saveEditor(_ profile: TunnelProfile, secrets: borrowing ParsedSecrets) async throws {
        let saved = try ProfileEditorModel(profile: profile, secrets: secrets, featureFlags: featureFlags)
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
            // A new policy arms or disarms the manager. Existing policies only retry pending activation, so an ordinary
            // save never re-arms a tunnel the user turned off.
            // Always-on lockdown compiles into the on-demand rules, so changing it changes them too.
            let policyEdited = previous.map { Self.onDemandNeedsFollowing(from: $0, to: stored) }
                ?? (IOSOnDemandForm(policy: stored.onDemand).isEnabled || stored.protection.alwaysOnLockdown)
            await adoptSaved(stored, replacing: profile.id)
            let abandoned = token.map { abandonedEdits.contains($0) } ?? false
            // Only the editor that submitted this edit closes, and only while its wait is still open; a newer draft or
            // another tunnel's editor stays as it is.
            if !abandoned, editor === submitting {
                editor = nil
            }
            let needsActivation = policyEdited || pendingOnDemandActivation.contains(stored.id)
            let followed = needsActivation ? await settleOnDemandEdit(stored.id) : true
            if let token {
                if abandonedEdits.contains(token) {
                    operationMessage = IOSEditFeedback.savedAfterWaiting(stored.name)
                } else {
                    finishApply(token, message: nil)
                }
            }
            if !followed {
                operationMessage = Self.onDemandFailedMessage
            }
            return .saved
        } catch {
            return failedEdit(error, token: token, listedName: listedName)
        }
    }

    /// True when the saved on-demand options, or the rules compiled from them and from always-on lockdown, differ.
    static func onDemandRulesChanged(from old: TunnelProfile, to new: TunnelProfile) -> Bool {
        old.onDemand != new.onDemand
            || ProtocolConfigurationBuilder.build(old, platform: .iOS).onDemandRules
            != ProtocolConfigurationBuilder.build(new, platform: .iOS).onDemandRules
    }

    /// True when the manager's arming must follow the saved rules. Turning always-on lockdown off with the on-demand options
    /// unchanged only swaps the any-network rule for the tunnel's own, so it never arms: the manager is disarmed only when no
    /// rule remains, and otherwise keeps the armed state it has (a tunnel the person turned off stays off).
    static func onDemandNeedsFollowing(from old: TunnelProfile, to new: TunnelProfile) -> Bool {
        guard onDemandRulesChanged(from: old, to: new) else { return false }
        let lockdownOff = old.protection.alwaysOnLockdown && !new.protection.alwaysOnLockdown && old.onDemand == new.onDemand
        guard lockdownOff else { return true }
        return ProtocolConfigurationBuilder.build(new, platform: .iOS).onDemandRules.isEmpty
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
    private func failedEdit(_ error: any Error, token: Int?, listedName: String) -> EditOutcome {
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
                operationMessage = message
            }
        } else {
            operationMessage = message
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
        // Lockdown is never paused: turning it on while a window is open on this tunnel ends the window first.
        if policy.alwaysOnLockdown, applied.signInPause?.profileID == id {
            await endSignInPause(restart: false)
            guard applied.signInPause == nil else { return false }
        }
        guard !isBusy else {
            operationMessage = IOSEditFeedback.busy
            return false
        }
        guard profilesUnavailable == nil, let listed = profiles.first(where: { $0.id == id }) else {
            operationMessage = "Protection settings could not be saved."
            return false
        }
        isBusy = true
        defer { isBusy = false }
        let running = isTunnelOn(id)
        var rulesChanged = false
        var message: String?
        do {
            // The stored document is the base, so nothing the in-memory copy lacks is written back.
            guard let previous = try await storedProfile(id) else { throw ProfileStoreError.notFound }
            var updated = previous
            updated.protection = policy
            // Validated exactly as an install is, also while the tunnel runs: a policy the provider would refuse at every
            // start is never saved.
            guard !updated.validate().contains(where: { $0.severity == .error }) else {
                throw TunnelError.invalidConfiguration(.invalidProfile)
            }
            // The mark is written before the system is, while the app sees the tunnel on.
            let changed = updated.protection != previous.protection
            let markedBefore = markBeforeWrite(id, changed: changed, running: running)
            let stored: TunnelProfile, predates: Bool
            do { (stored, predates) = try await persistProtection(updated, previous: previous, whileRunning: running) }
            catch {
                restoreMark(id, was: markedBefore)
                throw error
            }
            await settleMark(id, changed: stored.protection != previous.protection, running: running, predates: predates)
            // The mark goes to the shell file in this step, not with a later preference save.
            if !persistPending() {
                message = "Settings could not be saved."
            }
            if let index = profiles.firstIndex(where: { $0.id == id }) {
                profiles[index].protection = stored.protection
            }
            if selectedProfileID == id {
                protection = stored.protection
            }
            rulesChanged = Self.onDemandNeedsFollowing(from: previous, to: stored)
        } catch {
            operationMessage = "Protection settings for “\(listed.name)” could not be saved."
            return false
        }
        // Always-on lockdown compiles into the on-demand rules: a change to them arms or disarms the manager.
        if rulesChanged, await !settleOnDemandEdit(id) {
            message = Self.onDemandFailedMessage
        }
        operationMessage = message
        return true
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
