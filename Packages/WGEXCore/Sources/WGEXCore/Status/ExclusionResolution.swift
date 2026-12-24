// SPDX-License-Identifier: MIT
import Foundation

/// What one excluded host name currently stands for and who said so. Carried by `TunnelStatus.resolvedExclusions` as an
/// optional field, so an older app ignores it. Only names with at least one applied address appear.
public struct ExclusionResolution: Codable, Sendable, Hashable {
    /// Who answered the lookup.
    public enum Source: String, Codable, Sendable, Hashable {
        /// The tunnel's own DNS servers, asked through the tunnel.
        case tunnel
        /// The network's resolver, used only because the tunnel sets no DNS server.
        case network
    }

    /// The excluded host name as written in the profile.
    public let name: String
    /// The addresses (at most eight) the name stands for now, canonical text.
    public let addresses: [String]
    public let source: Source

    public init(name: String, addresses: [String], source: Source) {
        self.name = name; self.addresses = addresses; self.source = source
    }
}
