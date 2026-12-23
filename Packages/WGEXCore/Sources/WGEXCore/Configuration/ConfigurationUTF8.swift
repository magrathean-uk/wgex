// SPDX-License-Identifier: MIT

/// Validates without constructing String, including secret values. Everything after a `#` on a line is a comment and may be
/// any bytes (wg-quick reads it that way): nothing in it refuses the file. What a comment holds that is not plain text
/// (bytes that are not UTF-8, control and format characters, line separators) is noted, and `cleaningComments` keeps it out of the stored
/// copy. Keys, values and section headers stay strict.
package enum ConfigurationUTF8 {
    /// - Returns: true when a comment holds bytes that are not UTF-8, a control or format character, or a line separator.
    /// - Throws: a diagnostic naming the line of a key, value or header that is not UTF-8 text or holds a control character.
    package static func validate(_ raw: UnsafeRawBufferPointer) throws(ConfigParseError) -> Bool {
        var unreadableComment = false
        var start = 0; var line = 1
        while start < raw.count {
            var end = start
            var comment: Int?
            while end < raw.count, raw[end] != 10 {
                if comment == nil, raw[end] == 35 { comment = end }
                end += 1
            }
            try validateText(raw, start ..< (comment ?? end), line: line)
            // The carriage return of a CRLF line ending is not part of the comment.
            let commentEnd = end > start && raw[end - 1] == 13 ? end - 1 : end
            if let comment, comment + 1 <= commentEnd, !isPlainText(raw, comment + 1 ..< commentEnd) { unreadableComment = true }
            start = end + 1; line += 1
        }
        return unreadableComment
    }

    /// The stored copy of a file, and so everything WGEX later shows, exports or prints from it, carries no control or
    /// format character: a comment may hold any bytes, but an escape sequence or a lone carriage return there could redraw
    /// what a terminal or the text editor shows, a direction override could reorder it, and other WireGuard apps end the line,
    /// and so the comment, at U+2028 or U+2029. Each becomes U+FFFD (bytes that
    /// were not UTF-8 already did when the text was decoded). A tab stays, and so does the carriage return of a CRLF line
    /// ending. Outside comments there is nothing to replace: `validate` refused it.
    package static func cleaningComments(_ text: String) -> String {
        guard text.unicodeScalars.contains(where: { $0 != "\n" && $0 != "\t" && isUnsafeInComment($0) }) else { return text }
        let scalars = Array(text.unicodeScalars)
        var cleaned = String.UnicodeScalarView()
        var inComment = false
        for (index, scalar) in scalars.enumerated() {
            if scalar == "\n" {
                inComment = false
            } else if !inComment {
                inComment = scalar == "#"
            } else if scalar != "\t", isUnsafeInComment(scalar) {
                let endsLine = scalar == "\r" && (index + 1 == scalars.count || scalars[index + 1] == "\n")
                if !endsLine { cleaned.append("\u{FFFD}"); continue }
            }
            cleaned.append(scalar)
        }
        return String(cleaned)
    }

    private static func isPlainText(_ raw: UnsafeRawBufferPointer, _ range: Range<Int>) -> Bool {
        var index = range.lowerBound
        while index < range.upperBound {
            let first = raw[index]
            if first < 128 {
                if first != 9, first < 32 || first == 127 { return false }
                index += 1
            } else {
                guard let (value, length) = scalar(raw, at: index, end: range.upperBound), !isUnsafeInComment(value) else { return false }
                index += length
            }
        }
        return true
    }

    private static func validateText(_ raw: UnsafeRawBufferPointer, _ range: Range<Int>, line: Int) throws(ConfigParseError) {
        var index = range.lowerBound
        while index < range.upperBound {
            let first = raw[index]
            if first < 128 {
                if isASCIIControl(first) {
                    throw control(line)
                }
                index += 1
            } else {
                guard let (value, length) = scalar(raw, at: index, end: range.upperBound) else { throw notText(line) }
                if !(index == 0 && value.value == 0xFEFF), isControl(value) {
                    throw control(line)
                }
                index += length
            }
        }
    }

    package static func isUTF8(_ raw: UnsafeRawBufferPointer, _ range: Range<Int>) -> Bool {
        var index = range.lowerBound
        while index < range.upperBound {
            if raw[index] < 128 {
                index += 1
            } else {
                guard let (_, length) = scalar(raw, at: index, end: range.upperBound) else { return false }
                index += length
            }
        }
        return true
    }

    private static func isASCIIControl(_ byte: UInt8) -> Bool {
        byte < 32 && ![9, 10, 13].contains(byte) || byte == 127
    }

    private static func isControl(_ scalar: UnicodeScalar) -> Bool {
        scalar.properties.generalCategory == .control || scalar.properties.generalCategory == .format
    }

    /// Also the line and paragraph separators (U+2028, U+2029), at which other parsers start a new line.
    private static func isUnsafeInComment(_ scalar: UnicodeScalar) -> Bool {
        let category = scalar.properties.generalCategory
        return isControl(scalar) || category == .lineSeparator || category == .paragraphSeparator
    }

    private static func scalar(_ raw: UnsafeRawBufferPointer, at index: Int, end: Int) -> (UnicodeScalar, Int)? {
        let length: Int
        var scalar: UInt32
        switch raw[index] {
        case 0xC2 ... 0xDF: length = 2; scalar = UInt32(raw[index] & 31)
        case 0xE0 ... 0xEF: length = 3; scalar = UInt32(raw[index] & 15)
        case 0xF0 ... 0xF4: length = 4; scalar = UInt32(raw[index] & 7)
        default: return nil
        }
        guard index + length <= end else { return nil }
        for offset in 1 ..< length {
            let byte = raw[index + offset]
            guard (0x80 ... 0xBF).contains(byte) else { return nil }
            scalar = scalar << 6 | UInt32(byte & 63)
        }
        guard scalar >= (length == 2 ? 0x80 : length == 3 ? 0x800 : 0x10000), let value = UnicodeScalar(scalar)
        else { return nil }
        return (value, length)
    }

    private static func notText(_ line: Int) -> ConfigParseError {
        .diagnostics([ConfigDiagnostic(severity: .error, code: .notUTF8Text, line: line)])
    }

    private static func control(_ line: Int) -> ConfigParseError {
        .diagnostics([ConfigDiagnostic(severity: .error, code: .controlCharacter, line: line)])
    }
}
