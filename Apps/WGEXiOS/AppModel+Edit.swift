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
            let stored = try await persist(profile, model: saved)
            // A new policy arms or disarms the manager. Existing policies only retry pending activation, so an ordinary
            // save never re-arms a tunnel the user turned off.
            let policyEdited = previous.map { $0.onDemand != stored.onDemand } ?? IOSOnDemandForm(policy: stored.onDemand).isEnabled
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
    /// change goes through the journalled save that keeps the keys. An idle tunnel is installed straight away; a running
    /// one keeps its settings until it restarts, which `restartTunnel` does on request.
    func saveProtection(_ policy: ProtectionPolicy, for id: UUID) async -> Bool {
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
        do {
            // The stored document is the base, so nothing the in-memory copy lacks is written back.
            guard let previous = try await storedProfile(id) else { throw ProfileStoreError.notFound }
            var updated = previous
            updated.protection = policy
            let stored = try await persistProtection(updated, previous: previous, install: !running)
            if let index = profiles.firstIndex(where: { $0.id == id }) {
                profiles[index].protection = stored.protection
            }
            if selectedProfileID == id {
                protection = stored.protection
            }
        } catch {
            operationMessage = "Protection settings for “\(listed.name)” could not be saved."
            return false
        }
        if running {
            needsReinstall.insert(id)
            protectionRestartID = id
        } else {
            needsReinstall.remove(id)
            if protectionRestartID == id {
                protectionRestartID = nil
            }
        }
        operationMessage = nil
        return true
    }

    func persistProtection(_ updated: TunnelProfile, previous: TunnelProfile, install: Bool) async throws -> TunnelProfile {
        if let profileRepository {
            let manager = install ? profileManager : MobileProfileRepository.Manager(install: { _ in }, remove: profileManager.remove)
            return try await profileRepository.saveKeepingKeys(updated, previous: previous, manager: manager)
        }
        if install {
            return try await saveKeepingKeys(updated, previous: previous)
        }
        try await store.save(updated)
        return updated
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
