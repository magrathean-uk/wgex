// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

/// Plain-English import diagnostics. Messages never include input text; the only values they mention are
/// validated addresses, CIDRs and fixed tool names.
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
    internal static let emptyHook = "This hook directive was removed because it is empty. There is nothing to run."

    internal static func variant(_ variant: ConfigDiagnostic.Variant, key: String) -> String {
        "This is a \(variant.displayName) configuration (found \(key)). WGEX imports standard WireGuard .conf files only. Export a standard WireGuard configuration instead."
    }

    internal static let hookNotRetained = "This hook line was removed because it contained key material. It was not saved with the profile and was not run."
}
