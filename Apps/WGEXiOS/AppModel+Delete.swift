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

/// Deleting and reordering tunnels.
internal extension AppModel {
    func deleteProfile(_ id: UUID) async {
        guard let index = profiles.firstIndex(where: { $0.id == id }) else { return }
        await deleteProfiles(at: IndexSet(integer: index))
    }

    func deleteProfiles(at offsets: IndexSet) async {
        let deleting = offsets.compactMap { profiles.indices.contains($0) ? profiles[$0] : nil }
        guard !isBusy else { return reportNotDeleted(deleting, reason: IOSEditFeedback.busy) }
        guard profilesUnavailable == nil else {
            return reportNotDeleted(deleting, reason: Self.deletionReason(StorageUnavailable.profiles))
        }
        isBusy = true
        defer { isBusy = false }
        var failure: any Error?
        do {
            for profile in deleting {
                try await stopForDeletion(profile.id)
                try await removeStored(profile)
                forgetDeleted(profile)
            }
        } catch { failure = error }
        // Whatever was removed before a failure stays removed; the selection never points at a deleted profile.
        if !profiles.contains(where: { $0.id == selectedProfileID }) {
            selectedProfileID = profiles.first?.id
        }
        // With no tunnel left the shared value is what the next one starts with, and that is never a deleted tunnel's policy.
        if profiles.isEmpty {
            protection = Self.defaultProtection
        }
        await savePreferences()
        if let failure {
            let remaining = deleting.filter { gone in profiles.contains { $0.id == gone.id } }
            reportNotDeleted(remaining, reason: Self.deletionReason(failure))
        }
    }

    private func reportNotDeleted(_ remaining: [TunnelProfile], reason: String) {
        report(
            IOSDeletionRequest.failureMessage(names: remaining.map(\.name), reason: reason),
            about: remaining.count == 1 ? remaining.first?.id : nil,
        )
    }

    /// One VPN at a time on iOS: a tunnel known to run elsewhere means this one is down. Otherwise the app cannot rule out
    /// that this profile runs (unknown, idle or failed status), so it is stopped first.
    private func stopForDeletion(_ id: UUID) async throws {
        guard activeProfileID == nil || activeProfileID == id else { return }
        if activeProfileID == id {
            manualStopRequested = true
        }
        // Tolerated like remove: with the iOS VPN configuration gone there is nothing to stop, and the profile must still be
        // deletable. Any other failure still blocks, as the tunnel may be running.
        do { try await backend?.stop(id) }
        catch TunnelError.profileNotFound { /* No manager: nothing is running. */ }
    }

    /// Deletes a stored tunnel this version cannot read, with its VPN configuration and every key stored for it. Refused while the
    /// device is locked: a document that only waits for the unlock is not unreadable.
    func deleteUnreadable(_ id: UUID) async {
        guard let tunnel = unreadableTunnels.first(where: { $0.id == id }), let profileRepository else { return }
        guard !isBusy else {
            report(IOSDeletionRequest.failureMessage(names: [tunnel.title], reason: IOSEditFeedback.busy), about: id)
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            guard launchMarker.protectedDataAvailable() else { throw StorageUnavailable.profiles }
            try await stopForDeletion(id)
            try await profileRepository.deleteUnreadable(id, manager: profileManager) { id in try await self.purgeKeychain?(id) }
            unreadableTunnels.removeAll { $0.id == id }
            if profiles.isEmpty, unreadableTunnels.isEmpty {
                protection = Self.defaultProtection
            }
            pendingOnDemandActivation.remove(id)
            if requestedProfileID == id {
                requestedProfileID = nil
            }
            operationMessage = nil
        } catch {
            report(IOSDeletionRequest.failureMessage(names: [tunnel.title], reason: Self.deletionReason(error)), about: id)
        }
    }

    private func removeStored(_ profile: TunnelProfile) async throws {
        if let profileRepository {
            // Journalled intent, then manager, items and finally the document; a failure or termination is retried by the
            // next launch and never leaves a manager or items without a document that names them.
            try await profileRepository.delete(profile, manager: profileManager)
        } else {
            do { try await backend?.remove(profile.id, purgeSecrets: true) }
            catch TunnelError.profileNotFound { /* Never installed in the backend: nothing to remove there. */ }
            // Secrets before the document: a failure here keeps the document, so a retry still knows every reference; absent
            // items are not an error. No single failure can strand items without a document.
            try await secretComposition.deleteSecrets(of: profile)
            try await store.delete(profile.id)
        }
    }

    /// Drops everything that still names a profile that is gone.
    private func forgetDeleted(_ profile: TunnelProfile) {
        profiles.removeAll { $0.id == profile.id }
        pendingOnDemandActivation.remove(profile.id)
        if requestedProfileID == profile.id {
            requestedProfileID = nil
        }
        applied.forget(profile.id)
        keysMissing.remove(profile.id)
        if operationMessageProfileID == profile.id {
            operationMessage = nil
        }
        if applyingProfileID == profile.id {
            endApply(message: IOSEditFeedback.interrupted(profile.name))
        }
    }

    /// The reason shown beside a failed deletion; no message carries a path or configuration text.
    static func deletionReason(_ error: any Error) -> String {
        switch error {
        case StorageUnavailable.profiles:
            "Your tunnels are locked or unavailable. Unlock the device and try again."
        case is TunnelError:
            "The tunnel could not be stopped or removed from the device's VPN settings, so it may still be running."
        default:
            "Its saved data could not be removed. Try again."
        }
    }

    func moveProfiles(from offsets: IndexSet, to destination: Int) {
        guard destination >= 0, destination <= profiles.count, offsets.allSatisfy({ profiles.indices.contains($0) }) else { return }
        profiles.move(fromOffsets: offsets, toOffset: destination)
    }
}
