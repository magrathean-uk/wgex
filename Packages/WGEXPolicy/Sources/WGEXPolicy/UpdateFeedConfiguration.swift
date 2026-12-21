// SPDX-License-Identifier: MIT

import Foundation

/// The appcast URL and EdDSA public key a Release build carries (Info.plist SUFeedURL and SUPublicEDKey, filled from
/// build settings). The repository holds placeholders only; an updater is never started from them.
public struct UpdateFeedConfiguration: Sendable, Equatable {
    public let feed: URL
    public let publicEDKey: String

    /// Nil unless the feed is an https URL on a real host (not the `.invalid` placeholder) and the key is a base64
    /// Ed25519 public key (32 bytes). A missing, empty or placeholder value therefore means "updates not configured".
    public init?(feed: String?, publicEDKey: String?) {
        guard let feed, let url = URL(string: feed), url.scheme?.lowercased() == "https",
              let host = url.host?.lowercased(), host.contains("."), host != "invalid", !host.hasSuffix(".invalid"),
              url.user == nil, url.password == nil,
              let publicEDKey, Data(base64Encoded: publicEDKey)?.count == 32 else { return nil }
        self.feed = url
        self.publicEDKey = publicEDKey
    }
}
