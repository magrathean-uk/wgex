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

    /// Commits typed or pasted `text` (surrounding whitespace ignored) when it is a base64 WireGuard key; false, changing
    /// nothing, otherwise, so a bad key never replaces the model's valid state with an error.
    package static func commitKeyText(_ text: String, using commit: (borrowing SecretBytes) throws -> Void) -> Bool {
        var value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            return try value.withUTF8 { source in
                let bytes = try SecretBytes(copying: UnsafeRawBufferPointer(source))
                guard isKeyText(bytes) else { return false }
                try commit(bytes)
                return true
            }
        } catch { return false }
    }
}
