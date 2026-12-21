// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// Plain-word problem lines for the Mac sheets (SPEC 6.2 and 6.3) and the text editor of the Edit screens. A diagnostic with its own
/// message keeps it; the
/// generic Core copy, which is shared with other platforms, is reworded in SPEC 3 words where it matters on the Mac.
package enum MacTunnelProblems {
    package static func text(_ issue: ConfigDiagnostic, nameIsEmpty: Bool = false) -> String {
        if issue.code == .ignoredHook { return hookText(issue) }
        guard issue.message == UserStrings.diagnostic(issue.code) else { return issue.message }
        return reworded(issue, nameIsEmpty: nameIsEmpty)
    }

    private static func hookText(_ issue: ConfigDiagnostic) -> String {
        switch issue.hookOutcome {
        case .removedKeyMaterial: MacStrings.commandRemovedKeyMaterial
        case .removedEmpty: MacStrings.commandRemovedEmpty
        case .retained, nil: MacStrings.commandsAreKeptButNotRun
        }
    }

    /// The shared Core copy of a diagnostic, in the Mac's words where they differ.
    private static func reworded(_ issue: ConfigDiagnostic, nameIsEmpty: Bool) -> String {
        switch issue.code {
        case .unsupportedSetting: MacStrings.settingWasRemoved
        case .duplicatePeer: MacStrings.serversShareAKey
        case .keyInUseElsewhere: MacStrings.keyUsedByAnotherTunnel
        case .noAddresses: MacStrings.needsAnAddress
        case .noPeers: MacStrings.needsAServer
        case .limitExceeded where nameIsEmpty: MacStrings.typeATunnelName
        default: issue.message
        }
    }

    /// One line per distinct problem, errors first.
    package static func lines(_ issues: [ConfigDiagnostic], nameIsEmpty: Bool = false) -> [String] {
        var seen = Set<String>()
        let ordered = issues.filter { $0.severity == .error } + issues.filter { $0.severity == .warning }
        return ordered.map { text($0, nameIsEmpty: nameIsEmpty) }.filter { seen.insert($0).inserted }
    }
}
