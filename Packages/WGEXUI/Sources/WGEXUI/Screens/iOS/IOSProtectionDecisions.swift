// SPDX-License-Identifier: MIT
import Foundation

/// The pure decisions behind the Protection page's discard alert and its Restart button.
public enum IOSProtectionDecisions {
    /// What a tap in the list does while a protection page may hold unsaved changes.
    public enum Navigation: Equatable, Sendable {
        case select
        case askToDiscard
    }

    /// A tap that leaves a dirty Protection page never discards its draft without asking.
    public static func navigation(dirty: Bool, onProtection: Bool, leavesProtection: Bool) -> Navigation {
        dirty && onProtection && leavesProtection ? .askToDiscard : .select
    }

    /// "Restart now" is offered only on the page of the tunnel whose saved change is waiting for a restart.
    public static func showsRestart(restartID: UUID?, profileID: UUID) -> Bool {
        restartID == profileID
    }

    /// The button is disabled while another change is in flight.
    public static func restartEnabled(isBusy: Bool) -> Bool {
        !isBusy
    }
}
