// SPDX-License-Identifier: MIT
import WGEXCore

/// The facts a person decides on, the same for a single review and for a row of a batch.
public struct ImportReviewSummary: Equatable {
    public let destination: String
    public let peerCount: Int
    public let addresses: String
    public let routes: String
    public let dns: String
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
        let ranges = profile.peers.flatMap(\.allowedIPs).map(\.stringRepresentation)
        let rest = Set(ranges).subtracting(["0.0.0.0/0", "::/0"])
        let routes = ranges.isEmpty ? MacStrings.unavailable
            : ranges.contains("0.0.0.0/0") && rest.isEmpty ? MacStrings.allTraffic : ranges.joined(separator: ", ")
        let addresses = profile.interface.addresses.map(\.stringRepresentation).joined(separator: ", ")
        let dns = profile.interface.dns.map(\.stringRepresentation).joined(separator: ", ")
        return ImportReviewSummary(
            destination: destination, peerCount: profile.peers.count,
            addresses: addresses.isEmpty ? MacStrings.unavailable : addresses,
            routes: routes, dns: dns.isEmpty ? ImportCopy.none : dns,
            warnings: diagnostics.filter { $0.severity == .warning },
        )
    }
}
