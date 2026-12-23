// SPDX-License-Identifier: MIT
import Foundation

/// The pure decisions behind the Protection page's discard alert and its Restart button.
public enum IOSProtectionDecisions {
    /// What a tap in the list does while an open protection page may hold unsaved changes.
    public enum Navigation: Equatable, Sendable {
        case select
        case askToDiscard
    }

    /// A tap that leaves a dirty protection page never discards its draft without asking, whether that page was opened from
    /// Settings or from a tunnel's page.
    public static func navigation(dirty: Bool, leavesPage: Bool) -> Navigation {
        dirty && leavesPage ? .askToDiscard : .select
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
