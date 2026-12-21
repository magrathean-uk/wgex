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

/// Tracking a tunnel apply (a restart after an edit) so its progress reads once.
internal extension AppModel {
    /// A tunnel switch interrupts an edit; restarting the edited tunnel waits for its own install result.
    func trackApply(_ update: TunnelStatus) {
        guard let applying = applyingProfileID else { return }
        if let other = update.activeProfileID, other != applying {
            abandonApply(message: IOSEditFeedback.interrupted(profileName(applying)))
        }
    }

    func profileName(_ id: UUID) -> String {
        profiles.first { $0.id == id }?.name ?? "this tunnel"
    }

    /// Starts an active tunnel edit's progress; only its install confirms success, while the deadline reports unconfirmed.
    func beginApply(_ id: UUID) -> Int {
        apply.deadline?.cancel()
        let token = apply.token &+ 1
        apply = ApplyProgress(token: token)
        applyingProfileID = id
        let deadline = applyDeadline
        apply.deadline = Task { [weak self] in
            guard await (try? Task.sleep(for: deadline)) != nil, let self, apply.token == token else { return }
            abandonApply(message: IOSEditFeedback.unconfirmed(profileName(id)))
        }
        return token
    }

    /// Ends the current apply with an outcome: nil for success, otherwise the message shown.
    func endApply(message: String?) {
        apply.deadline?.cancel()
        apply = ApplyProgress(token: apply.token &+ 1)
        applyingProfileID = nil
        operationMessage = message
    }

    /// Stops waiting for the edit in flight while its save is unresolved. Only the progress ends: `isBusy` is the one
    /// edit-in-flight flag and stays set until the save returns, so no second save, protection save, deletion or import
    /// can overlap it. The open editor is told the outcome is not confirmed, and `commitEdit` still reports the late
    /// result, naming the tunnel and whether the edit was saved.
    func abandonApply(message: String) {
        let token = apply.token
        endApply(message: message)
        abandonedEdits.insert(token)
        editGate?.resolve(.unconfirmed(message))
        editGate = nil
    }

    /// The install of edit `token` returned: it ends the progress only while that edit is still the current one, so a
    /// late completion never clears a newer edit, a switch or a deadline already reported.
    func finishApply(_ token: Int, message: String?) {
        guard apply.token == token, applyingProfileID != nil else { return }
        endApply(message: message)
    }
}
