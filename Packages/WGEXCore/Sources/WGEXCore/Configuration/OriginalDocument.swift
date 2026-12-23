// SPDX-License-Identifier: MIT
import Foundation

/// One `key = value` line of an original text: the line, the lowercased key and the value's byte range inside the line.
package struct OriginalEntry {
    package let line: Int
    package let key: String
    package let value: Range<Int>
}

/// `[Interface]` or `[Peer]`: its header line and the key lines up to the next header.
package struct OriginalSection {
    package let isPeer: Bool
    package let header: Int
    package var entries: [OriginalEntry] = []
    /// The last line that belongs to the section (its last key line, or the header).
    package var last: Int { entries.last?.line ?? header }
}

package struct OriginalLine {
    package var content: [UInt8]
    package var eol: [UInt8]
    /// Byte offset of the line in the text (0 for a line built by an edit).
    package var offset = 0
}

package enum OriginalLineKind {
    case section(String), entry(String, Range<Int>), other
}

/// An original text read the way the importer reads it, keeping every byte so that edits can be applied in place.
package struct OriginalDocument {
    package var lines: [OriginalLine] = []
    /// `[Interface]` first, then the peers in the order of the text; a file may have them in any order.
    package var sections: [OriginalSection] = []
    package var eol: [UInt8] = [10]

    package func value(_ entry: OriginalEntry) -> String {
        String(decoding: lines[entry.line].content[entry.value], as: UTF8.self)
    }

    package func values(_ section: OriginalSection, _ key: String) -> [String] {
        section.entries.filter { $0.key == key }.map(value)
    }

    /// The absolute byte ranges of the values of `PrivateKey` in `[Interface]` and `PresharedKey` in `[Peer]`: the only places
    /// a key may be put back.
    package var keyValueRanges: Set<Range<Int>> {
        var result: Set<Range<Int>> = []
        for section in sections {
            for entry in section.entries where entry.key == (section.isPeer ? "presharedkey" : "privatekey") {
                let start = lines[entry.line].offset
                result.insert(start + entry.value.lowerBound ..< start + entry.value.upperBound)
            }
        }
        return result
    }

    /// nil for anything the parser would refuse (a stray carriage return, a key outside a section, an unknown section).
    package init?(_ text: String) {
        guard let split = Self.splitLines(Array(text.utf8)) else { return nil }
        lines = split.lines
        eol = split.eol
        guard let built = Self.sections(of: lines) else { return nil }
        sections = built
    }

    private static func lineEnd(_ bytes: [UInt8], from start: Int) -> Int {
        var end = start
        while end < bytes.count, bytes[end] != 10 {
            end += 1
        }
        return end
    }

    /// Splits at line feeds, taking a carriage return before one as part of the line ending. The first ending seen is the
    /// document's. nil for a carriage return anywhere else.
    private static func splitLines(_ bytes: [UInt8]) -> (lines: [OriginalLine], eol: [UInt8])? {
        var lines: [OriginalLine] = []
        var documentEOL: [UInt8]?
        var start = 0
        while start < bytes.count {
            let end = lineEnd(bytes, from: start)
            var content = Array(bytes[start ..< end])
            var eol: [UInt8] = end < bytes.count ? [10] : []
            if end < bytes.count, content.last == 13 {
                content.removeLast(); eol = [13, 10]
            }
            guard !content.contains(13) else { return nil }
            if documentEOL == nil, !eol.isEmpty { documentEOL = eol }
            lines.append(OriginalLine(content: content, eol: eol, offset: start))
            start = end + 1
        }
        return (lines, documentEOL ?? [10])
    }

    private static func sections(of lines: [OriginalLine]) -> [OriginalSection]? {
        var sections: [OriginalSection] = []
        for (index, line) in lines.enumerated() {
            let offset = index == 0 && line.content.starts(with: [0xEF, 0xBB, 0xBF]) ? 3 : 0
            switch classify(line.content, from: offset, interface: sections.last?.isPeer == false) {
            case let .section(name):
                guard name == "[interface]" || name == "[peer]" else { return nil }
                sections.append(OriginalSection(isPeer: name == "[peer]", header: index))
            case let .entry(key, value):
                guard !sections.isEmpty else { return nil }
                sections[sections.count - 1].entries.append(OriginalEntry(line: index, key: key, value: value))
            case .other: break
            }
        }
        let interfaces = sections.filter { !$0.isPeer }
        guard sections.isEmpty || interfaces.count == 1 else { return nil }
        return interfaces + sections.filter(\.isPeer)
    }

    private static func trim(_ bytes: [UInt8], _ range: Range<Int>) -> Range<Int> {
        var start = range.lowerBound, end = range.upperBound
        while start < end, bytes[start] == 32 || bytes[start] == 9 {
            start += 1
        }
        while end > start, bytes[end - 1] == 32 || bytes[end - 1] == 9 {
            end -= 1
        }
        return start ..< end
    }

    private static func split(_ bytes: [UInt8], _ range: Range<Int>) -> (key: String, value: Range<Int>)? {
        guard let equals = bytes[range].firstIndex(of: 61) else { return nil }
        let key = String(decoding: bytes[trim(bytes, range.lowerBound ..< equals)], as: UTF8.self).lowercased()
        return (key, trim(bytes, equals + 1 ..< range.upperBound))
    }

    /// Reads a line as the importer does: text from `#` on is a comment, except an interface comment that carries the
    /// WGEX exclusions.
    package static func classify(_ bytes: [UInt8], from offset: Int, interface: Bool) -> OriginalLineKind {
        let comment = bytes[offset...].firstIndex(of: 35) ?? bytes.count
        let range = trim(bytes, offset ..< comment)
        if !range.isEmpty {
            if bytes[range.lowerBound] == 91 { return .section(String(decoding: bytes[range], as: UTF8.self).lowercased()) }
            guard let (key, value) = split(bytes, range) else { return .other }
            return .entry(key, value)
        }
        if interface, comment < bytes.count, let (key, value) = split(bytes, trim(bytes, comment + 1 ..< bytes.count)),
           key == TunnelExclusions.wgQuickKey.lowercased()
        {
            return .entry(key, value)
        }
        return .other
    }
}

/// True when every key placeholder in the text is the whole value of a `PrivateKey` line in `[Interface]` or a `PresharedKey`
/// line in `[Peer]`. A placeholder anywhere else (a comment, a hook, a line WGEX ignores) would be replaced by a key on export,
/// so a text that has one is never stored or exported as it is.
package func placeholdersAreOnlyKeyValues(_ text: String) -> Bool {
    let bytes = Array(text.utf8)
    let ranges = bytes.withUnsafeBytes { SecretPlaceholder.ranges(in: $0) }
    guard !ranges.isEmpty else { return true }
    guard let document = OriginalDocument(text) else { return false }
    let allowed = document.keyValueRanges
    return ranges.allSatisfy { allowed.contains($0) }
}
