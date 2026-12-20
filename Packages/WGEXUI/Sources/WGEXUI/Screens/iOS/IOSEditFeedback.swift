// SPDX-License-Identifier: MIT
import Foundation

/// Copy for the outcome of an edit save on iPhone and iPad. Every line names the tunnel and says whether the edit was saved.
public enum IOSEditFeedback {
    public static func notSaved(_ name: String) -> String {
        "“\(name)” was not saved. Your edits are still open. Try again."
    }

    public static func reconnectFailed(_ name: String) -> String {
        "“\(name)” could not reconnect with the edit, so the edit was not saved. Your edits are still open. Retry."
    }

    /// The wait ended while the save was still unresolved.
    public static func unconfirmed(_ name: String) -> String {
        "It is not confirmed that the edit to “\(name)” was saved or applied. Check the tunnel status before saving again."
    }

    public static func interrupted(_ name: String) -> String {
        "Switching tunnels interrupted the edit to “\(name)”. It is not confirmed whether it was saved. Check the tunnel status and retry."
    }

    /// The saved edit's late result, after the wait had already ended unconfirmed.
    public static func savedAfterWaiting(_ name: String) -> String {
        "The edit to “\(name)” was saved. Applying it to the running tunnel could not be confirmed. Check the tunnel status."
    }

    public static func notSavedAfterWaiting(_ name: String, reason: String) -> String {
        "The edit to “\(name)” was not saved: \(reason)"
    }

    /// An edit, protection save, deletion or import was refused because another change has not finished.
    public static let busy = "Another change is still in progress. Try again when it finishes."

    /// Why a cancelled or timed-out install means the edit was rolled back.
    public static let rolledBack = "it could not be applied, so the previous settings were restored."

    public static func restartFailed(_ name: String) -> String {
        "“\(name)” could not be restarted. Check the tunnel status."
    }
}
