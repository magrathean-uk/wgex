// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// Plain-word problem lines for the Mac sheets (SPEC 6.2 and 6.3) and the text editor of the Edit screens. A diagnostic with its own message keeps it; the
/// generic Core copy, which is shared with other platforms, is reworded in SPEC 3 words where it matters on the Mac.
package enum MacTunnelProblems {
    package static func text(_ issue: ConfigDiagnostic, nameIsEmpty: Bool = false) -> String {
        if issue.code == .ignoredHook {
            switch issue.hookOutcome {
            case .removedKeyMaterial: return MacStrings.commandRemovedKeyMaterial
            case .removedEmpty: return MacStrings.commandRemovedEmpty
            case .retained, nil: return MacStrings.commandsAreKeptButNotRun
            }
        }
        guard issue.message == UserStrings.diagnostic(issue.code) else { return issue.message }
        switch issue.code {
        case .unsupportedSetting: return MacStrings.settingWasRemoved
        case .duplicatePeer: return MacStrings.serversShareAKey
        case .keyInUseElsewhere: return MacStrings.keyUsedByAnotherTunnel
        case .noAddresses: return MacStrings.needsAnAddress
        case .noPeers: return MacStrings.needsAServer
        case .limitExceeded where nameIsEmpty: return MacStrings.typeATunnelName
        default: return issue.message
        }
    }

    /// One line per distinct problem, errors first.
    package static func lines(_ issues: [ConfigDiagnostic], nameIsEmpty: Bool = false) -> [String] {
        var seen = Set<String>()
        let ordered = issues.filter { $0.severity == .error } + issues.filter { $0.severity == .warning }
        return ordered.map { text($0, nameIsEmpty: nameIsEmpty) }.filter { seen.insert($0).inserted }
    }

    /// SPEC 6.2: "All traffic" for 0.0.0.0/0, with or without ::/0; otherwise the list.
    package static func routes(_ profile: TunnelProfile) -> String {
        let ranges = profile.peers.flatMap(\.allowedIPs).map(\.stringRepresentation)
        guard !ranges.isEmpty else { return MacStrings.unavailable }
        let rest = Set(ranges).subtracting(["0.0.0.0/0", "::/0"])
        return ranges.contains("0.0.0.0/0") && rest.isEmpty ? MacStrings.allTraffic : ranges.joined(separator: ", ")
    }
}
