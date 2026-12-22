// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation

/// Printable text for a terminal or an alert. A tunnel name or a path comes from a file the person may not have written, so
/// control, format (which includes the bidirectional overrides and zero-width characters), line-separator and
/// paragraph-separator characters never reach a screen as themselves.
public enum CLIText {
    /// Whether `scalar` is one of the characters shown as `?`: any Cc, Cf, Zl or Zp scalar.
    public static func isUnsafe(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator: true
        default: false
        }
    }

    public static func plain(_ text: String) -> String {
        String(String.UnicodeScalarView(text.unicodeScalars.map { isUnsafe($0) ? "?" : $0 }))
    }

    /// `plain`, except that line breaks and tabs stay: a multi-line text for a terminal.
    public static func plainKeepingLines(_ text: String) -> String {
        String(String.UnicodeScalarView(text.unicodeScalars.map { $0 == "\n" || $0 == "\t" ? $0 : (isUnsafe($0) ? "?" : $0) }))
    }

    /// `plain` text of at most `limit` characters, with an ellipsis when cut: the one place a name goes into an alert.
    public static func shortName(_ text: String, limit: Int = 60) -> String {
        let clean = plain(text)
        return clean.count > limit ? String(clean.prefix(limit)) + "…" : clean
    }

    /// `text` padded with spaces to `width` characters.
    internal static func padded(_ text: String, _ width: Int) -> String {
        text + String(repeating: " ", count: max(0, width - text.count))
    }

    /// JSON text with every unsafe scalar written as a `\u` escape (a surrogate pair above U+FFFF). The serialiser already
    /// escapes C0 controls; C1 and format characters would otherwise reach the terminal raw. Such a scalar can only sit inside
    /// a string, so the escape is always valid.
    internal static func escapingUnsafe(json: String) -> String {
        var output = ""
        for scalar in json.unicodeScalars {
            guard isUnsafe(scalar), scalar.value >= 0x7F else { output.unicodeScalars.append(scalar); continue }
            for unit in String(scalar).utf16 { output += String(format: "\\u%04x", unit) }
        }
        return output
    }
}
