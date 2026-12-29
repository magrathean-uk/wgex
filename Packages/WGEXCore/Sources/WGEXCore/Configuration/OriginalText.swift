// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation

public struct OriginalText: Codable, Sendable, Hashable {
    /// Stands in the kept text for a key-shaped token that no key line holds.
    package static let redactionMarker = "$WGEX_REDACTED$"

    /// Parsed secrets use "$WGEX_SECRET:<ref-id>$"; other key-shaped tokens use "$WGEX_REDACTED$".
    /// Lines WGEX does not use (`Table = 1234`, `FwMark`, `SaveConfig`) and comments are kept as written, except for such tokens.
    public var text: String
    /// Digest of the raw import bytes, keys included. Held only while an import is in memory: the stored form does not carry
    /// it (a digest over a key lets anyone with a guess confirm it), and a document that has one is read without it.
    public var sha256OfOriginal: Data
    /// Digest of restored export bytes after irreversible redaction, before secret placeholder insertion. In memory only,
    /// like `sha256OfOriginal`.
    public var sha256OfRedactedOriginal: Data?

    private enum CodingKeys: String, CodingKey { case text }

    public init(from decoder: any Decoder) throws {
        text = try decoder.container(keyedBy: CodingKeys.self).decode(String.self, forKey: .text)
        sha256OfOriginal = Data()
        sha256OfRedactedOriginal = nil
    }

    /// Only the text is stored; an old document's digests are dropped at its next save.
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(text, forKey: .text)
    }

    /// The most a stored document keeps: the importer's own file bound. A larger text is not stored (see `retargeted`) and a
    /// stored document that claims more is read without it.
    public static let maximumStoredBytes = ParseLimits.default.maximumBytes

    /// True when original export cannot reproduce the import byte for byte.
    public var wasRedacted: Bool {
        sha256OfRedactedOriginal != nil
    }

    public init(text: String, sha256OfOriginal: Data) {
        self.init(text: text, sha256OfOriginal: sha256OfOriginal, sha256OfRedactedOriginal: nil)
    }

    public init(text: String, sha256OfOriginal: Data, sha256OfRedactedOriginal: Data?) {
        self.text = text; self.sha256OfOriginal = sha256OfOriginal
        self.sha256OfRedactedOriginal = sha256OfRedactedOriginal
    }

    /// The text with each placeholder of `old` replaced by the placeholder `new` holds for the same key (the import's
    /// references become the saved ones), so a later export finds the keys the document now points at. nil when the result
    /// is over `maximumStoredBytes`, or when a placeholder sits anywhere but the value of a key line (a literal one planted in a
    /// comment or a hook would be replaced by a key on export): the caller then stores no original.
    public func retargeted(from old: SecretReferences, to new: SecretReferences) -> OriginalText? {
        var targets: [String: String] = [:]
        if old.privateKey != new.privateKey { targets[old.privateKey.placeholder] = new.privateKey.placeholder }
        for (peer, reference) in old.presharedKeys {
            if let target = new.presharedKeys[peer], target != reference { targets[reference.placeholder] = target.placeholder }
        }
        var result = self
        // What is kept for storage carries no digest of the raw import.
        result.sha256OfOriginal = Data(); result.sha256OfRedactedOriginal = nil
        if !targets.isEmpty {
            let bytes = Array(text.utf8)
            let ranges = bytes.withUnsafeBytes { SecretPlaceholder.ranges(in: $0) }
            var output: [UInt8] = []; output.reserveCapacity(bytes.count)
            var cursor = 0
            for range in ranges where range.lowerBound >= cursor {
                guard let target = targets[String(decoding: bytes[range], as: UTF8.self)] else { continue }
                output.append(contentsOf: bytes[cursor ..< range.lowerBound]); output.append(contentsOf: target.utf8)
                cursor = range.upperBound
            }
            output.append(contentsOf: bytes[cursor...])
            result.text = String(decoding: output, as: UTF8.self)
        }
        guard result.text.utf8.count <= Self.maximumStoredBytes, placeholdersAreOnlyKeyValues(result.text) else { return nil }
        return result
    }

    package init(
        redacting raw: UnsafeRawBufferPointer, secrets: [(Range<Int>, String)], publicValues: [Range<Int>],
    ) {
        let protected = (secrets.map(\.0) + publicValues).sorted { $0.lowerBound < $1.lowerBound }
        let redactions = OriginalKeyRedactor.ranges(in: raw, excluding: protected)
        let irreversible = redactions.map { ($0, Self.redactionMarker) }
        let replacements = (secrets + irreversible).sorted { $0.0.lowerBound < $1.0.lowerBound }
        var publicBytes: [UInt8] = []; publicBytes.reserveCapacity(raw.count)
        defer {
            publicBytes.withUnsafeMutableBytes { bytes in
                if let base = bytes.baseAddress {
                    _ = memset_s(base, bytes.count, 0, bytes.count)
                }
            }
        }
        var cursor = 0
        for (range, replacement) in replacements {
            publicBytes.append(contentsOf: raw[cursor ..< range.lowerBound])
            publicBytes.append(contentsOf: replacement.utf8); cursor = range.upperBound
        }
        publicBytes.append(contentsOf: raw[cursor ..< raw.count])
        let cleaned = ConfigurationUTF8.cleaningComments(String(decoding: publicBytes, as: UTF8.self))
        text = cleaned
        sha256OfOriginal = OriginalKeyRedactor.hash(raw, replacing: [])
        // A cleaned comment cannot be had back either: the export is then checked against the cleaned text with its keys.
        if !cleaned.utf8.elementsEqual(publicBytes) {
            sha256OfRedactedOriginal = OriginalKeyRedactor.hash(cleaned, restoring: secrets, from: raw)
        } else {
            sha256OfRedactedOriginal = irreversible.isEmpty ? nil : OriginalKeyRedactor.hash(raw, replacing: irreversible)
        }
    }
}

private enum OriginalKeyRedactor {
    /// Scan borrowed bytes only. Commented-out public keys are deliberately redacted too.
    /// Match conservatively even beside other token characters, to the end of the run: a word directly before a key starts the
    /// match, so the key ends later. No secret-bearing copies are made.
    static func ranges(in raw: UnsafeRawBufferPointer, excluding protected: [Range<Int>]) -> [Range<Int>] {
        var result: [Range<Int>] = []
        var cursor = 0
        for range in protected + [raw.count ..< raw.count] {
            while cursor < range.lowerBound {
                let count = KeyShape.tokenLength(in: raw, at: cursor, end: range.lowerBound)
                guard count > 0 else { cursor += 1; continue }
                let end = KeyShape.runEnd(in: raw, from: cursor + count, end: range.lowerBound)
                result.append(cursor ..< end)
                cursor = end
            }
            cursor = range.upperBound
        }
        return result
    }

    /// The digest of `text` with each key's placeholder turned back into the bytes `raw` holds for it. No key is copied.
    static func hash(_ text: String, restoring secrets: [(Range<Int>, String)], from raw: UnsafeRawBufferPointer) -> Data {
        var hasher = SHA256()
        let bytes = Array(text.utf8)
        var cursor = 0
        // The placeholders stand on key lines, which cleaning leaves alone, so they come in the order of their values.
        for (range, placeholder) in secrets.sorted(by: { $0.0.lowerBound < $1.0.lowerBound }) {
            let marker = Array(placeholder.utf8)
            guard let start = (cursor ..< max(cursor, bytes.count - marker.count + 1))
                .first(where: { bytes[$0 ..< $0 + marker.count].elementsEqual(marker) })
            else { continue }
            bytes[cursor ..< start].withUnsafeBytes { hasher.update(bufferPointer: $0) }
            hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: raw[range]))
            cursor = start + marker.count
        }
        bytes[cursor...].withUnsafeBytes { hasher.update(bufferPointer: $0) }
        return Data(hasher.finalize())
    }

    static func hash(_ raw: UnsafeRawBufferPointer, replacing replacements: [(Range<Int>, String)]) -> Data {
        var hasher = SHA256()
        var cursor = 0
        for (range, replacement) in replacements {
            hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: raw[cursor ..< range.lowerBound]))
            Array(replacement.utf8).withUnsafeBytes { hasher.update(bufferPointer: $0) }
            cursor = range.upperBound
        }
        hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: raw[cursor ..< raw.count]))
        return Data(hasher.finalize())
    }
}
