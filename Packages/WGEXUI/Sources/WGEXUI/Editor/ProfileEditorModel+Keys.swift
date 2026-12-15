// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

extension ProfileEditorModel {
    public func excludePrivateNetworks(peerID: UUID) {
        setPrivateNetworksExcluded(true, peerID: peerID)
    }

    /// Whether `text` is a base64 WireGuard key (32 bytes), checked without touching the draft or its key errors.
    package static func isKeyText(_ text: borrowing SecretBytes) -> Bool {
        (try? PresharedKey(parsing: text, encoding: .base64)) != nil
    }
}
