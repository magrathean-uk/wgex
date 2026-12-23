// SPDX-License-Identifier: MIT

/// Conservative recognition of 32-byte key shapes; never retains matched bytes.
public enum KeyShape {
    /// A standard/base64url token, padded or unpadded, or hexadecimal bytes.
    public enum Kind: Sendable, Hashable { case base64, hex }

    /// UTF-8 byte range and shape, without the matched value.
    public struct Match: Sendable, Hashable {
        /// UTF-8 offsets of the recognised token.
        public let range: Range<Int>
        /// Encoding family; values are never retained.
        public let kind: Kind
    }

    /// Whether a public field (a name, a host name, a hook line) holds a key, checked on borrowed bytes without copying them.
    /// Long names and paths are ordinary there, so length alone is not enough: a key is 64 hexadecimal digits, a run that ends as
    /// a padded key does, or a whole run of 43 characters in mixed case that decodes canonically to 32 bytes.
    public static func contains(in bytes: some Collection<UInt8>) -> Bool {
        guard hasLongRun(in: bytes) else { return false }
        var standard = KeyRun(url: false); var url = KeyRun(url: true); var hex = 0
        for byte in bytes {
            hex = isHex(byte) ? hex + 1 : 0
            if hex >= 64 || standard.endsKey(before: byte) || url.endsKey(before: byte) {
                return true
            }
        }
        return standard.endsKey(before: nil) || url.endsKey(before: nil)
    }

    /// Whether 43 characters of a key's alphabets stand in a row: the cheap check that settles almost every field.
    private static func hasLongRun(in bytes: some Collection<UInt8>) -> Bool {
        var run = 0
        for byte in bytes {
            run = isBase64(byte, url: false) || byte == 45 || byte == 95 ? run + 1 : 0
            if run >= 43 { return true }
        }
        return false
    }

    /// One run of characters of a base64 alphabet inside a public field.
    private struct KeyRun {
        let url: Bool
        private var length = 0
        private var hasUpper = false
        private var hasLower = false
        private var isPadded = false
        private var last: UInt8 = 0

        init(url: Bool) {
            self.url = url
        }

        /// Takes the next byte (nil at the end of the field); true when the run it ends is a key.
        mutating func endsKey(before next: UInt8?) -> Bool {
            if let next, !isPadded {
                if isBase64(next, url: url) {
                    take(next)
                    return false
                }
                if next == 61, length >= 43 {
                    isPadded = true
                    return false
                }
            }
            let endsAsKey = hasUpper && hasLower && isCanonicalEnd(last)
            // In `NAME=value` the `=` is no padding: only the end of the field or a separator after it makes it one, or, where the
            // text goes on directly (`s/x/KEY=/`, a URL path), a run in mixed case that ends as the 32 bytes of a key do.
            let continues = next.map { isBase64($0, url: false) || isBase64($0, url: true) } ?? false
            let found = (length == 43 && endsAsKey) || (isPadded && (!continues || endsAsKey))
            self = KeyRun(url: url)
            if let next, isBase64(next, url: url) {
                take(next)
            }
            return found
        }

        private mutating func take(_ byte: UInt8) {
            length += 1; last = byte
            hasUpper = hasUpper || (65 ... 90).contains(byte)
            hasLower = hasLower || (97 ... 122).contains(byte)
        }
    }

    /// Whether the last of 43 characters leaves the two bits after the 32nd byte at zero, as every encoder writes it.
    private static func isCanonicalEnd(_ byte: UInt8) -> Bool {
        switch byte {
        case 65 ... 90: (byte - 65).isMultiple(of: 4)
        case 97 ... 122: (byte - 71).isMultiple(of: 4)
        case 48 ... 57: (byte + 4).isMultiple(of: 4)
        default: false
        }
    }

    /// Scans conservatively even beside token characters; hexadecimal takes precedence. With `includeFragments`, the form for
    /// redaction, a match takes the rest of its run: a path or word directly before a key starts the match, so the key ends later.
    public static func matches(in bytes: UnsafeRawBufferPointer, includeFragments: Bool = false, wholeTokens: Bool = false) -> [Match] {
        var result: [Match] = []
        var start = 0
        while start < bytes.count {
            var length = tokenLength(in: bytes, at: start, end: bytes.count)
            if includeFragments, length == 0, bytes.count - start >= 42 {
                let prefix = bytes[start ..< start + 42]
                if prefix.allSatisfy({ isBase64($0, url: false) }) || prefix.allSatisfy({ isBase64($0, url: true) }) {
                    length = 42
                }
            }
            if includeFragments, length == 43, bytes.count - start > 43,
               isBase64(bytes[start + 43], url: false) || isBase64(bytes[start + 43], url: true)
            {
                length = 44
            }
            let hex = length == 64
            if includeFragments, length > 0 {
                length = runEnd(in: bytes, from: start + length, end: bytes.count) - start
            }
            let before = start > 0 && (hex ? isHex(bytes[start - 1]) : isBase64(bytes[start - 1], url: false) || isBase64(
                bytes[start - 1],
                url: true,
            ))
            let after = start + length < bytes
                .count && (hex ? isHex(bytes[start + length]) : isBase64(bytes[start + length], url: false) || isBase64(
                    bytes[start + length],
                    url: true,
                ))
            if length > 0, !wholeTokens || (!before && !after) {
                result.append(Match(range: start ..< start + length, kind: hex ? .hex : .base64))
            }
            start += max(length, 1)
        }
        return result
    }

    /// Length of a key-shaped token at a byte offset, bounded by `end`.
    public static func tokenLength(in bytes: UnsafeRawBufferPointer, at start: Int, end: Int) -> Int {
        guard start >= 0, end <= bytes.count, start < end else { return 0 }
        if end - start >= 64, bytes[start ..< start + 64].allSatisfy(isHex) {
            return 64
        }
        guard end - start >= 43 else { return 0 }
        let prefix = bytes[start ..< start + 43]
        guard prefix.allSatisfy({ isBase64($0, url: false) }) || prefix.allSatisfy({ isBase64($0, url: true) }) else { return 0 }
        return end - start >= 44 && bytes[start + 43] == 61 ? 44 : 43
    }

    /// End of the run of key characters that `offset` continues, with its padding. Padding before `offset` ended the run.
    package static func runEnd(in bytes: UnsafeRawBufferPointer, from offset: Int, end limit: Int) -> Int {
        guard offset > 0, offset <= limit, bytes[offset - 1] != 61 else { return offset }
        let end = bytes[offset ..< limit].firstIndex { !isBase64($0, url: false) && !isBase64($0, url: true) } ?? limit
        return end < limit && bytes[end] == 61 ? end + 1 : end
    }

    private static func isBase64(_ byte: UInt8, url: Bool) -> Bool {
        (65 ... 90).contains(byte) || (97 ... 122).contains(byte) || (48 ... 57).contains(byte) ||
            (url ? byte == 45 || byte == 95 : byte == 43 || byte == 47)
    }

    private static func isHex(_ byte: UInt8) -> Bool {
        (48 ... 57).contains(byte) || (65 ... 70).contains(byte) || (97 ... 102).contains(byte)
    }
}
