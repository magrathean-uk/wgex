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

    /// Connect on demand was saved for a tunnel while another one is in use; arming it now would turn that one off.
    public static func onDemandWaits(_ name: String) -> String {
        "“\(name)” was saved. Its connect on demand starts when you next turn it on, because another tunnel is in use."
    }

    /// The tunnel was asked to stop, but its saved rules could not be turned off.
    public static func mayComeBack(_ name: String) -> String {
        "“\(name)” was turned off, but connect on demand could not be. It may connect again by itself. If it does, turn it off again."
    }

    /// The stop was not confirmed and the saved rules could not be armed again.
    public static func restartFailedOnDemandOff(_ name: String) -> String {
        "“\(name)” could not be restarted, and its connect on demand is off until you next turn it on. Check the tunnel status."
    }

    public static func restartFailed(_ name: String) -> String {
        "“\(name)” could not be restarted. Check the tunnel status."
    }
}

/// Where the app's one message shows. A message about one tunnel belongs to that tunnel's page and sheets; the list, which
/// shows every message, names the tunnel.
public nonisolated enum IOSOperationMessage {
    /// The message for the page of tunnel `page` (nil: a place about no one tunnel, such as the Add a Tunnel sheet).
    public static func shown(_ message: String?, about owner: UUID?, on page: UUID?) -> String? {
        owner == nil || owner == page ? message : nil
    }

    /// The message for the list: led by the tunnel's name unless it says it already.
    public static func listed(_ message: String?, name: String?) -> String? {
        guard let message, let name, !message.contains("“\(name)”") else { return message }
        return "“\(name)”: \(message)"
    }
}
