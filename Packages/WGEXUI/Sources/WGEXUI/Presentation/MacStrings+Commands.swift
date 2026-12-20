// SPDX-License-Identifier: MIT

import Foundation

/// Copy that names the tunnel a Mac command acts on, and General's selection and notification wording.
public nonisolated extension MacStrings {
    static let selectedTunnel = "Selected tunnel"
    static let selectedTunnelNote = "The tunnel the window shows. Choose how a tunnel starts on its own page."
    static let notificationsNotYetAvailable = "Not yet available"
    static let menuNeedsEditing = "Needs editing: add an address and a server"
    static let commandNoTunnel = "No tunnel"

    /// "Disconnect “Home”": one-off action on a named tunnel.
    static func commandTitle(_ verb: String, tunnel: String) -> String {
        "\(verb) \u{201C}\(tunnel)\u{201D}"
    }

    static func commandEnableOnDemand(tunnel: String) -> String {
        "\(enableOnDemand) for \u{201C}\(tunnel)\u{201D}"
    }

    static func commandDisableOnDemand(tunnel: String) -> String {
        "\(disableOnDemand) for \u{201C}\(tunnel)\u{201D}"
    }

    static func commandDisableOnDemandAndDeactivate(tunnel: String) -> String {
        "\(disableOnDemandAndDeactivate) \u{201C}\(tunnel)\u{201D}"
    }

    static func commandCancelActivating(tunnel: String) -> String {
        "Cancel activating \u{201C}\(tunnel)\u{201D}"
    }

    /// A command already in flight, shown disabled in place of the one it blocks.
    static func commandInFlight(_ words: String, tunnel: String) -> String {
        "\(words) \u{201C}\(tunnel)\u{201D}…"
    }

    static func helpActivate(tunnel: String, stopsOther: Bool) -> String {
        let base = "Activates \u{201C}\(tunnel)\u{201D} now. Its on-demand setting does not change."
        return stopsOther ? base + " The running tunnel is deactivated first." : base
    }

    static func helpDeactivate(tunnel: String) -> String {
        "Deactivates \u{201C}\(tunnel)\u{201D} now. Its on-demand setting does not change."
    }

    static func helpCancelActivating(tunnel: String) -> String {
        "Stops activating \u{201C}\(tunnel)\u{201D}."
    }

    static func helpEnableOnDemand(tunnel: String) -> String {
        "Arms on-demand for \u{201C}\(tunnel)\u{201D}. It is not activated now; it connects when its rule matches."
    }

    static func helpDisableOnDemand(tunnel: String) -> String {
        "Stops on-demand from activating \u{201C}\(tunnel)\u{201D}. A running tunnel is not changed."
    }

    static func helpDisableOnDemandAndDeactivate(tunnel: String) -> String {
        "Deactivates \u{201C}\(tunnel)\u{201D} and stops on-demand from activating it again."
    }

    /// The destination's line while another tunnel owns the menu's measurements.
    static func menuSwitching(to tunnel: String) -> String {
        "Switching to \u{201C}\(tunnel)\u{201D}…"
    }

    static func menuActivating(tunnel: String) -> String {
        "Activating \u{201C}\(tunnel)\u{201D}…"
    }

    /// A long tunnel name or value, shortened in the middle for the menu; the window shows it in full.
    static func menuShortened(_ text: String, limit: Int) -> String {
        guard text.count > limit, limit > 2 else { return text }
        let keep = limit - 1
        let tail = keep / 2
        let head = keep - tail
        return String(text.prefix(head)) + "…" + String(text.suffix(tail))
    }

    static let commandsCatalogue: [String] = [
        selectedTunnel, selectedTunnelNote, notificationsNotYetAvailable, menuNeedsEditing, commandNoTunnel,
    ]
}
