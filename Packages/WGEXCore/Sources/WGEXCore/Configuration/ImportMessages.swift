// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

/// Plain-English import diagnostics. Messages never include input text; the only values they mention are
/// validated addresses, CIDRs, exclusion entries and fixed tool names.
package enum ImportMessages {
    internal static func hook(_ classification: HookClassification) -> String {
        switch classification.category {
        case .convertible:
            if classification.proposals.isEmpty {
                return "This hook line only undoes DNS or route changes, so WGEX did not run it. WGEX removes its own settings when the tunnel disconnects; nothing else is needed."
            }
            let actions = classification.proposals.map(\.summary).joined(separator: "; ")
            return "This hook line only changes DNS or routes, so WGEX did not run it. Use the native setting instead: \(actions)."
        case .linuxOnly:
            let tool = classification.tool ?? "a Linux tool"
            return "This hook line uses \(tool), a Linux-only tool that would fail on macOS, so WGEX did not run it. Use DNS, AllowedIPs or exclusions for the same effect, or keep the original file for the Linux machine."
        case .notConvertible:
            return "WGEX has no native setting for this hook line and did not run it. If the tunnel needs it, do that step yourself before connecting."
        }
    }

    internal static let fwMark = "FwMark marks packets for Linux policy routing. WGEX does not use it, so it was ignored. If you relied on it to keep some traffic outside the tunnel, add those destinations as exclusions."
    internal static let saveConfig = "SaveConfig tells wg-quick to rewrite the file when the tunnel stops. WGEX never rewrites your imported file, so it was ignored. Edit the profile in WGEX instead."
    internal static let tableValue = "Table selects a Linux routing table, which WGEX does not use. Routes follow AllowedIPs instead. Use Table = off if you want no routes at all."
    /// Names the entries, because the line itself reads as a comment and every review shows its warnings.
    internal static func exclusionsInComment(_ entries: [String]) -> String {
        "Exclusions: \(entries.joined(separator: ", ")). This line looks like a comment, but WGEX applies it: traffic to these leaves outside the tunnel, and on a Mac the kill switch does not stop it."
    }

    internal static let hookRouteNeedsOneServer = "A hook line that adds a route was not converted, because WGEX cannot tell which server the route belongs to. Add the range to that server's AllowedIPs yourself."
    internal static let hookRouteTableOff = "A hook line that adds a route was not converted, because this tunnel has Table = off and WGEX installs no routes for it."
    internal static let emptyHook = "This hook directive was removed because it is empty. There is nothing to run."

    /// "This is an AmneziaWG configuration": the article follows the product name's first sound, whichever name it is.
    internal static func thisIs(_ variant: ConfigDiagnostic.Variant) -> String {
        "This is \(indefiniteArticle(for: variant.displayName)) \(variant.displayName) configuration"
    }

    package static func variant(_ variant: ConfigDiagnostic.Variant, key: String) -> String {
        "\(thisIs(variant)) (found \(key)). \(standardOnly)"
    }

    internal static let standardOnly = "WGEX imports standard WireGuard .conf files only. Export a standard WireGuard configuration instead."

    /// "a" or "an" for a word read aloud: "an" before a vowel letter (AmneziaWG, OpenVPN), except where U sounds like "you"
    /// (Unix, USB). Product names are plain words, so the first letters decide.
    package static func indefiniteArticle(for word: String) -> String {
        let lowered = word.lowercased()
        guard let first = lowered.first else { return "a" }
        if "aeio".contains(first) { return "an" }
        let soundsLikeYou = ["uni", "use", "usb", "uro", "utf", "uk"].contains { lowered.hasPrefix($0) }
        return first == "u" && !soundsLikeYou ? "an" : "a"
    }

    /// What an unfinished but valid file still needs. They are shown as warnings: the tunnel is added and finished in the editor.
    internal static let needsAddress = "Needs an address before it can connect. Add one in the editor after adding the tunnel."
    internal static let needsServer = "Needs a server before it can connect. Add one in the editor after adding the tunnel."
    internal static let needsAllowedIPs = "No server has an AllowedIPs range, so nothing would use the tunnel and it cannot connect. Add one in the editor after adding the tunnel."
    internal static let peerRoutesNothing = "This peer routes nothing."

    internal static let hookNotRetained = "This hook line was removed because it contained key material. It was not saved with the profile and was not run."
}
