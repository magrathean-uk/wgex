// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// Words for the history readers (Mac and mobile Log pages).
package nonisolated enum HistoryCopy {
    package static let jumpToLatest = "Jump to Latest"

    /// What the Events view holds, and which clock it and its saved file use.
    package static let eventsNote =
        "Events: the last \(TunnelStatus.recentEventLimit) since WGEX started, oldest first. Times show in your time zone; a saved or shared file uses UTC."

    /// What the Raw view holds; its lines and its saved file use the same clock.
    package static let rawNote =
        "Raw: the log as the background service keeps it, oldest first. Times are UTC, in the screen and in a saved or shared file."

    package static func note(raw: Bool) -> String {
        raw ? rawNote : eventsNote
    }

    /// The Events note on iPhone and iPad, where the app records what it sees and the VPN extension keeps the handshakes.
    package static let deviceEventsNote =
        "Events: the last \(TunnelStatus.recentEventLimit) that WGEX saw since it started, with the running tunnel's handshakes, oldest first. Times show in your time zone; a saved or shared file uses UTC."

    /// The Raw note on iPhone and iPad, which have no background service.
    package static let deviceRawNote =
        "Raw: the log WGEX and its VPN extension keep on this device, oldest first. Times are UTC, in the screen and in a saved or shared file."

    package static func deviceNote(raw: Bool) -> String {
        raw ? deviceRawNote : deviceEventsNote
    }

    /// Message in the save panel, naming exactly what is written.
    package static func saveNote(raw: Bool) -> String {
        raw
            ? "Saves the Raw view: every line shown, oldest first, with UTC times."
            : "Saves the Events view: the last \(TunnelStatus.recentEventLimit) events, oldest first, with UTC times."
    }

    package static let refreshFailedTitle = "Not up to date"
    package static func retained(updated: Date?) -> String {
        guard let updated else { return "The last refresh failed. These lines may be out of date." }
        let time = updated.formatted(.dateTime.hour().minute().second())
        return "The last refresh failed. These lines are from \(time); newer lines may be missing."
    }
}
