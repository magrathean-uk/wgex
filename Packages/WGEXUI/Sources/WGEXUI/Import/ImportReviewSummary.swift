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
        let exclusions = profile.exclusions.entries.map(\.text).joined(separator: ", ")
        return ImportReviewSummary(
            destination: destination, peerCount: profile.peers.count,
            addresses: addresses.isEmpty ? MacStrings.unavailable : addresses,
            routes: routes, dns: dns.isEmpty ? ImportCopy.none : dns,
            exclusions: exclusions.isEmpty ? nil : exclusions,
            warnings: diagnostics.filter { $0.severity == .warning },
        )
    }
}
