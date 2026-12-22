// SPDX-License-Identifier: MIT
import Foundation

/// Reads a configuration saved as UTF-16 with a byte-order mark (what a PowerShell redirect on Windows writes) as UTF-8
/// text, so the parser sees one encoding. Nothing else is guessed: UTF-8, with or without a mark, passes through untouched,
/// and any other text that is not UTF-8 stays refused.
package enum ConfigurationUTF16 {
    /// The UTF-8 form of `raw` when it starts with a UTF-16 byte-order mark; nil when it does not and is to be read as it is.
    /// The caller owns the returned bytes and wipes them: they hold the configuration's secrets.
    /// - Throws: `invalidUTF8` for UTF-16 that is cut short or malformed, for UTF-32, and for UTF-16 without a mark
    ///   (its ASCII text has a zero byte next to every letter, which UTF-8 text never has).
    package static func utf8(from raw: UnsafeRawBufferPointer) throws(ConfigParseError) -> [UInt8]? {
        guard let littleEndian = try byteOrder(of: raw) else { return nil }
        guard raw.count.isMultiple(of: 2) else { throw .invalidUTF8 }
        // A UTF-16 unit never takes more than three UTF-8 bytes, so this capacity is never outgrown: no reallocation
        // leaves an unwiped copy of the text behind.
        var output = [UInt8]()
        output.reserveCapacity(raw.count / 2 * 3)
        do { try decode(raw, littleEndian: littleEndian, into: &output) } catch {
            output.withUnsafeMutableBytes { buffer in
                if let base = buffer.baseAddress { _ = memset_s(base, buffer.count, 0, buffer.count) }
            }
            throw .invalidUTF8
        }
        return output
    }

    /// The byte order the mark announces; nil when there is no UTF-16 mark.
    private static func byteOrder(of raw: UnsafeRawBufferPointer) throws(ConfigParseError) -> Bool? {
        guard raw.count >= 2 else { return nil }
        switch (raw[0], raw[1]) {
        case (0xFF, 0xFE):
            // FF FE 00 00 is the mark of UTF-32 little-endian, which is not UTF-16 text with a NUL after the mark.
            if raw.count >= 4, raw[2] == 0, raw[3] == 0 { throw .invalidUTF8 }
            return true
        case (0xFE, 0xFF): return false
        default:
            if (raw[0] == 0) != (raw[1] == 0) { throw .invalidUTF8 }
            return nil
        }
    }

    private static func decode(
        _ raw: UnsafeRawBufferPointer, littleEndian: Bool, into output: inout [UInt8],
    ) throws(ConfigParseError) {
        var index = 2
        while index < raw.count {
            let unit = codeUnit(raw, at: index, littleEndian: littleEndian)
            index += 2
            var value = UInt32(unit)
            if (0xD800 ... 0xDBFF).contains(unit) {
                guard index < raw.count else { throw .invalidUTF8 }
                let low = codeUnit(raw, at: index, littleEndian: littleEndian)
                guard (0xDC00 ... 0xDFFF).contains(low) else { throw .invalidUTF8 }
                index += 2
                value = 0x10000 + (UInt32(unit - 0xD800) << 10) + UInt32(low - 0xDC00)
            }
            guard let scalar = Unicode.Scalar(value), let encoded = UTF8.encode(scalar) else { throw .invalidUTF8 }
            output.append(contentsOf: encoded)
        }
    }

    private static func codeUnit(_ raw: UnsafeRawBufferPointer, at index: Int, littleEndian: Bool) -> UInt16 {
        let first = UInt16(raw[index]), second = UInt16(raw[index + 1])
        return littleEndian ? first | second << 8 : first << 8 | second
    }
}

/// The UTF-8 form of a configuration saved as UTF-16 with a byte-order mark; nil when `bytes` is not that (or is malformed
/// UTF-16, which the parser then refuses itself). For a caller that must look at the text before the parser does (the iPhone's
/// "does this look like a configuration" check). The caller wipes the returned copy: it holds the configuration's secrets.
public func configurationUTF8(fromUTF16 bytes: [UInt8]) -> [UInt8]? {
    let converted = bytes.withUnsafeBytes { try? ConfigurationUTF16.utf8(from: $0) }
    return converted ?? nil
}
