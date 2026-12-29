// SPDX-License-Identifier: MIT
import WGEXCore

/// The facts a person decides on, the same for a single review and for a row of a batch.
public struct ImportReviewSummary: Equatable {
    public let destination: String
    public let peerCount: Int
    public let addresses: String
    public let routes: String
    public let dns: String
    /// What the file sends outside the tunnel, every entry named; nil when it excludes nothing.
    public let exclusions: String?
    /// Warnings only; errors are shown as the reason an item is unavailable.
    public let warnings: [ConfigDiagnostic]

    public var servers: String { ImportCopy.servers(peerCount) }
}

public extension ImportReviewModel {
    var summary: ImportReviewSummary {
        let profile = profile
        let destination = if let replaced = replacementName {
            ImportCopy.destinationReplaces(replaced)
        } else if duplicates.contains(where: \.sameName) {
            ImportCopy.destinationNumbered
        } else {
            ImportCopy.destinationNew
        }
        let routes = RouteSummary.text(profile)
        let addresses = profile.interface.addresses.map(\.stringRepresentation).joined(separator: ", ")
        let dns = profile.interface.dns.map(\.stringRepresentation).joined(separator: ", ")
        return ImportReviewSummary(
            destination: destination, peerCount: profile.peers.count,
            addresses: addresses.isEmpty ? MacStrings.unavailable : addresses,
            routes: routes, dns: dns.isEmpty ? ImportCopy.none : dns,
            exclusions: Self.exclusionText(profile),
            warnings: diagnostics.filter { $0.severity == .warning },
        )
    }

    /// What a row of the iPhone and iPad list says under the tunnel before it can be added: what the file sends outside the
    /// tunnel, every entry named, then each distinct warning with its line.
    var listNotes: [String] {
        // Read straight from the file, not through `summary`, which formats every route for each row of a list.
        let found = diagnostics.filter { $0.severity == .warning }
        let exclusions = Self.exclusionText(profile).map { ["\(MacStrings.exclusions): \($0)"] } ?? []
        let warnings = found.filter { $0.code != .ignoredHook }.map { issue in
            issue.line.map { "\(EditorStrings.line($0)): \(issue.message)" } ?? issue.message
        }
        var seen = Set<String>()
        return (exclusions + warnings + ImportReviewScreen.hookLines(for: found)).filter { seen.insert($0).inserted }
    }

    private static func exclusionText(_ profile: TunnelProfile) -> String? {
        let text = profile.exclusions.entries.map(\.text).joined(separator: ", ")
        return text.isEmpty ? nil : text
    }
}
