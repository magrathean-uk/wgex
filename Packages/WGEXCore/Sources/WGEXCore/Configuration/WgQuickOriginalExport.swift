// SPDX-License-Identifier: MIT
import Foundation

/// What an export of one stored tunnel can carry of the file it was imported from.
public enum ExportFidelity: Sendable, Equatable {
    /// No original is kept (a tunnel made in the editor, or stored before originals were kept): normalised text.
    case normalised
    /// The settings are unchanged since import: the imported file, byte for byte apart from the keys put back.
    case original
    /// The user edited the tunnel: the imported file with the edits applied in place; its comments and unsupported lines stay.
    case originalWithEdits
    /// An original is kept but the edits cannot be applied to it without losing lines: normalised text.
    case normalisedFallback

    /// True when the export drops lines of a file the user imported, which the export sheet says.
    public var omitsOriginalLines: Bool {
        self == .normalisedFallback
    }
}

/// Export text with key placeholders, decided from the public document alone (no key is read to plan).
public struct WgQuickExportPlan: Sendable, Equatable {
    public let text: String
    public let fidelity: ExportFidelity
    /// Lines of the original that the export keeps and the tunnel does not use (`Table = 1234`, `FwMark`, `SaveConfig`, ...).
    public let unusedLineCount: Int

    public init(text: String, fidelity: ExportFidelity, unusedLineCount: Int = 0) {
        self.text = text; self.fidelity = fidelity; self.unusedLineCount = unusedLineCount
    }
}

/// Plans the export of a stored tunnel. The original text is used when the tunnel still says what the file said; edits are
/// applied onto it as changed values in place, new keys appended to their section and removed keys removed. The result is
/// parsed again and must say exactly what the tunnel says, otherwise the plan falls back to normalised text. It falls back too
/// when the result holds a key placeholder anywhere but the value of a key line, a tampered original included.
public func planWgQuickExport(_ profile: TunnelProfile) -> WgQuickExportPlan {
    let normalised = serialiseWgQuick(profile)
    guard let original = profile.original else { return WgQuickExportPlan(text: normalised, fidelity: .normalised) }
    guard let applied = WgQuickOriginalEditor.apply(to: original.text, normalised: normalised),
          placeholdersAreOnlyKeyValues(applied.text)
    else { return WgQuickExportPlan(text: normalised, fidelity: .normalisedFallback) }
    return WgQuickExportPlan(
        text: applied.text, fidelity: applied.changed ? .originalWithEdits : .original, unusedLineCount: applied.unused,
    )
}

/// Puts the keys back into a plan. Keys go only where a key line says (checked again here, so a plan built by hand cannot place
/// one elsewhere); a marker the document does not own stays as written.
public func restoreWgQuickPlan(_ plan: WgQuickExportPlan, secrets: borrowing ParsedSecrets) throws -> SecretText {
    guard placeholdersAreOnlyKeyValues(plan.text) else { throw ConfigurationError.invalidSecretReference }
    return try restoreWgQuickText(plan.text, secrets: secrets, preserveLiteralMarkers: plan.fidelity != .normalised)
}

private enum WgQuickOriginalEditor {
    static let redaction = OriginalText.redactionMarker
    static let secretKeys: Set<String> = ["privatekey", "presharedkey"]
    /// Keys the tunnel holds; every other key line of an original is one the export keeps but WGEX does not use.
    static let modelledKeys: Set<String> = [
        "privatekey", "address", "dns", "listenport", "mtu", "publickey", "presharedkey", "allowedips", "endpoint",
        "persistentkeepalive", TunnelExclusions.wgQuickKey.lowercased(),
    ]
    /// Keys whose lines are comma lists the model merges into one value.
    static let listKeys: Set<String> = ["address", "dns", "allowedips"]
    /// Keys the tunnel holds as single lines, so that lines beyond the tunnel's own count are unused.
    static let countedKeys: Set<String> = ["table", "preup", "postup", "predown", "postdown"]

    /// The original, the tunnel as the original says it, and the tunnel now (both normalised).
    private struct Comparison {
        let source: OriginalDocument
        let old: OriginalDocument
        let new: OriginalDocument
    }

    /// Changes to apply to the original's lines; nothing is applied until the result has been checked.
    private struct Edits {
        var replaced: [Int: [UInt8]] = [:]
        var removed: Set<Int> = []
        var inserted: [Int: [[UInt8]]] = [:]
        var appended: [[UInt8]] = []
        /// Set when the tunnel's values cannot be had from the original's lines by edits (an item list in a new order).
        var impossible = false
        var isEmpty: Bool { replaced.isEmpty && removed.isEmpty && inserted.isEmpty && appended.isEmpty }
    }

    static func apply(to original: String, normalised: String) -> (text: String, changed: Bool, unused: Int)? {
        guard let source = OriginalDocument(original), let target = OriginalDocument(normalised), let previous = settings(original),
              let before = OriginalDocument(serialiseWgQuick(previous)), source.sections.count == before.sections.count,
              source.sections.first?.isPeer == false, target.sections.first?.isPeer == false
        else { return nil }
        let comparison = Comparison(source: source, old: before, new: target)
        var edits = Edits()
        diff(source.sections[0], before.sections[0], target.sections[0], comparison, &edits)
        guard reconcilePeers(comparison, &edits), !edits.impossible else { return nil }
        let text = edits.isEmpty ? original : assemble(source, edits)
        if !edits.isEmpty, !confirms(text, normalised: target) { return nil }
        return (text, !edits.isEmpty, unusedLines(in: text, target: target))
    }

    /// Matches the original's peers with the tunnel's by public key, diffs each pair, removes the peers the tunnel dropped and
    /// appends new ones. False when the result would list the peers in another order than the tunnel does.
    private static func reconcilePeers(_ cmp: Comparison, _ edits: inout Edits) -> Bool {
        let wanted = cmp.new.sections
        // The offsets of each key's peers, last one first, so that `popLast` takes the first peer not matched yet.
        var waiting: [[String]: [Int]] = [:]
        for offset in wanted.indices.dropFirst().reversed() {
            waiting[cmp.new.values(wanted[offset], "publickey"), default: []].append(offset)
        }
        var order: [Int] = []
        for index in 1 ..< cmp.source.sections.count {
            let key = cmp.old.values(cmp.old.sections[index], "publickey")
            if let match = waiting[key]?.popLast() {
                order.append(match)
                diff(cmp.source.sections[index], cmp.old.sections[index], wanted[match], cmp, &edits)
            } else {
                for line in cmp.source.sections[index].header ... cmp.source.sections[index].last { edits.removed.insert(line) }
            }
        }
        let matched = Set(order)
        let added = wanted.indices.dropFirst().filter { !matched.contains($0) }
        order += added
        for section in added.map({ wanted[$0] }) {
            // The serialiser puts a blank line before every peer.
            if !((edits.appended.last ?? cmp.source.lines.last?.content)?.allSatisfy { $0 == 32 || $0 == 9 } ?? true) {
                edits.appended.append([])
            }
            edits.appended += cmp.new.lines[section.header ... section.last].map(\.content)
        }
        return order == order.sorted()
    }

    /// Per key of one section: see `diffKey`. Keys are compared as the model reads them, except the key lines, whose placeholders
    /// are compared as written so a replaced key is pointed at its current placeholder.
    private static func diff(
        _ section: OriginalSection, _ before: OriginalSection, _ wanted: OriginalSection, _ cmp: Comparison, _ edits: inout Edits,
    ) {
        var keys: [String] = []
        for entry in wanted.entries + before.entries + section.entries where entry.key != "publickey" && !keys.contains(entry.key) {
            keys.append(entry.key)
        }
        for key in keys {
            diffKey(key, section, before, wanted, cmp, &edits)
        }
    }

    /// The lines of one key. Old and new values are matched by value first (so deleting an earlier line leaves each remaining
    /// line with its own comment); a line whose value is gone takes a new value, one value alone in place with its inline
    /// comment, otherwise as a fresh line; extra new values are added after the key's last line, extra old lines removed.
    private static func diffKey(
        _ key: String, _ section: OriginalSection, _ before: OriginalSection, _ wanted: OriginalSection, _ cmp: Comparison,
        _ edits: inout Edits,
    ) {
        let own = section.entries.filter { $0.key == key && !cmp.source.value($0).contains(redaction) }
        if listKeys.contains(key), own.count > 1,
           diffList(key, own, wanted.entries.filter { $0.key == key }, before: before.entries.filter { $0.key == key }, cmp, &edits)
        { return }
        let previous = secretKeys.contains(key)
            ? own.map(cmp.source.value)
            : cmp.old.values(before, key).filter { !$0.contains(redaction) }
        let current = wanted.entries.filter { $0.key == key }
        let currentValues = current.map(cmp.new.value)
        guard previous != currentValues else { return }
        let pairs = commonPairs(previous, currentValues)
        let keptOld = Set(pairs.map(\.old)), keptNew = Set(pairs.map(\.new))
        let freeOld = own.indices.filter { !keptOld.contains($0) }
        let freeNew = current.indices.filter { !keptNew.contains($0) }
        let alone = own.count == 1 && current.count == 1
        for (position, newIndex) in freeNew.enumerated() {
            guard position < freeOld.count else {
                edits.inserted[own.last?.line ?? section.last, default: []].append(cmp.new.lines[current[newIndex].line].content)
                continue
            }
            let target = own[freeOld[position]]
            let fresh = cmp.new.lines[current[newIndex].line].content
            if alone {
                let line = cmp.source.lines[target.line].content
                edits.replaced[target.line] = Array(line[..<target.value.lowerBound]) + Array(cmp.new.value(current[newIndex]).utf8)
                    + Array(line[target.value.upperBound...])
            } else {
                edits.replaced[target.line] = fresh
            }
        }
        for index in freeOld.dropFirst(freeNew.count) { edits.removed.insert(own[index].line) }
    }

    /// A comma list kept on several lines (`AllowedIPs` twice): the items of each line stay or go by value, so a line keeps its own
    /// comment; a line left empty goes; items that are new are added as one line after the key's last. False when the lines
    /// do not hold the items that the tunnel read from them (the caller then rewrites by position).
    private static func diffList(
        _ key: String, _ own: [OriginalEntry], _ current: [OriginalEntry], before: [OriginalEntry], _ cmp: Comparison, _ edits: inout Edits,
    ) -> Bool {
        func items(_ value: String) -> [String] {
            value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        }
        let raw = own.map { items(cmp.source.value($0)) }
        let old = before.flatMap { items(cmp.old.value($0)) }
        let new = current.flatMap { items(cmp.new.value($0)) }
        let read = raw.map { $0.map { reading($0, key: key) } }
        guard read.flatMap(\.self).sorted() == old.sorted() else { return false }
        var spare = new.reduce(into: [String: Int]()) { $0[$1, default: 0] += 1 }
        var result: [String] = []
        for ((line, names), entry) in zip(zip(raw, read), own) {
            let kept = zip(line, names).filter { _, name in
                guard spare[name, default: 0] > 0 else { return false }
                spare[name, default: 0] -= 1; return true
            }
            result += kept.map(\.1)
            guard kept.count < line.count else { continue }
            if kept.isEmpty {
                edits.removed.insert(entry.line)
            } else {
                let bytes = cmp.source.lines[entry.line].content
                edits.replaced[entry.line] = Array(bytes[..<entry.value.lowerBound]) + Array(kept.map(\.0).joined(separator: ", ").utf8)
                    + Array(bytes[entry.value.upperBound...])
            }
        }
        let added = new.filter { name in
            guard spare[name, default: 0] > 0 else { return false }
            spare[name, default: 0] -= 1; return true
        }
        if let first = current.first, !added.isEmpty {
            let prefix = cmp.new.lines[first.line].content[..<first.value.lowerBound]
            edits.inserted[own.last?.line ?? 0, default: []].append(Array(prefix) + Array(added.joined(separator: ", ").utf8))
        }
        if modelOrder(result + added, key: key) != new { edits.impossible = true }
        return true
    }

    /// One item of a comma list as the tunnel writes it.
    private static func reading(_ item: String, key: String) -> String {
        if key == "dns" { return (try? DNSServer(item))?.stringRepresentation ?? item.lowercased() }
        return (try? IPAddressRange(item))?.stringRepresentation ?? item
    }

    /// The items in the order the tunnel lists them: it keeps DNS servers before search domains, whatever the lines say.
    private static func modelOrder(_ items: [String], key: String) -> [String] {
        guard key == "dns" else { return items }
        let isServer = { (item: String) in (try? DNSServer(item)) != nil }
        return items.filter(isServer) + items.filter { !isServer($0) }
    }

    /// The longest common subsequence of two value lists, as index pairs. The common head and tail are taken first, and a
    /// middle too large to table is left unmatched (its lines are then rewritten by position), so a hostile file cannot make
    /// this slow.
    private static func commonPairs(_ old: [String], _ new: [String]) -> [(old: Int, new: Int)] {
        var head = 0
        while head < min(old.count, new.count), old[head] == new[head] {
            head += 1
        }
        var tail = 0
        while tail < min(old.count, new.count) - head, old[old.count - 1 - tail] == new[new.count - 1 - tail] {
            tail += 1
        }
        var pairs = (0 ..< head).map { (old: $0, new: $0) }
        let a = Array(old[head ..< old.count - tail]), b = Array(new[head ..< new.count - tail])
        if !a.isEmpty, !b.isEmpty, a.count * b.count <= 250_000 {
            var table = [[Int32]](repeating: [Int32](repeating: 0, count: b.count + 1), count: a.count + 1)
            for i in stride(from: a.count - 1, through: 0, by: -1) {
                for j in stride(from: b.count - 1, through: 0, by: -1) {
                    table[i][j] = a[i] == b[j] ? table[i + 1][j + 1] + 1 : max(table[i + 1][j], table[i][j + 1])
                }
            }
            var i = 0, j = 0
            while i < a.count, j < b.count {
                if a[i] == b[j] {
                    pairs.append((old: head + i, new: head + j)); i += 1; j += 1
                } else if table[i + 1][j] >= table[i][j + 1] {
                    i += 1
                } else {
                    j += 1
                }
            }
        }
        pairs += (0 ..< tail).map { (old: old.count - tail + $0, new: new.count - tail + $0) }
        return pairs
    }

    private static func assemble(_ source: OriginalDocument, _ edits: Edits) -> String {
        var out: [OriginalLine] = []
        for (index, line) in source.lines.enumerated() {
            if !edits.removed.contains(index) { out.append(OriginalLine(content: edits.replaced[index] ?? line.content, eol: line.eol)) }
            out += (edits.inserted[index] ?? []).map { OriginalLine(content: $0, eol: source.eol) }
        }
        out += edits.appended.map { OriginalLine(content: $0, eol: source.eol) }
        // A file that had no final line break keeps having none; every other line is ended.
        let unterminated = source.lines.last?.eol.isEmpty ?? false
        for index in out.indices where out[index].eol.isEmpty { out[index].eol = source.eol }
        if unterminated, !out.isEmpty { out[out.count - 1].eol = [] }
        return String(decoding: out.flatMap { $0.content + $0.eol }, as: UTF8.self)
    }

    /// How many key lines of the text the tunnel does not use: lines of keys WGEX has no setting for, and hook and `Table` lines
    /// beyond what the tunnel itself writes.
    private static func unusedLines(in text: String, target: OriginalDocument) -> Int {
        guard let document = OriginalDocument(text) else { return 0 }
        func counts(_ doc: OriginalDocument) -> [String: Int] {
            doc.sections.flatMap(\.entries).reduce(into: [:]) { $0[$1.key, default: 0] += 1 }
        }
        let have = counts(document), want = counts(target)
        return have.reduce(0) { total, item in
            if modelledKeys.contains(item.key) { return total }
            return total + (countedKeys.contains(item.key) ? max(0, item.value - want[item.key, default: 0]) : item.value)
        }
    }

    /// The edited text, read again, must say what the tunnel says: every setting, every peer, and the placeholder on every key line.
    private static func confirms(_ text: String, normalised wanted: OriginalDocument) -> Bool {
        guard let read = settings(text), let document = OriginalDocument(text), let again = OriginalDocument(serialiseWgQuick(read)),
              document.sections.count == again.sections.count, document.sections.count == wanted.sections.count
        else { return false }
        func id(_ section: OriginalSection, in doc: OriginalDocument) -> String {
            section.isPeer ? "peer " + doc.values(section, "publickey").joined() : "interface"
        }
        func summary(_ doc: OriginalDocument) -> [String: [String: [String]]] {
            var result: [String: [String: [String]]] = [:]
            for section in doc.sections {
                var keys: [String: [String]] = [:]
                for entry in section.entries where !secretKeys.contains(entry.key) { keys[entry.key, default: []].append(doc.value(entry)) }
                result[id(section, in: doc)] = keys
            }
            return result
        }
        guard summary(again) == summary(wanted) else { return false }
        // Key lines: the n-th peer of the text is the n-th of its reading, which is a peer of the tunnel.
        let peers = Dictionary(wanted.sections.map { (id($0, in: wanted), $0) }, uniquingKeysWith: { first, _ in first })
        for (section, reading) in zip(document.sections, again.sections) {
            guard let match = peers[id(reading, in: again)] else { return false }
            for key in secretKeys where document.values(section, key) != wanted.values(match, key) { return false }
        }
        return true
    }

    /// The tunnel an original text says, read with a stand-in for every key placeholder. No key is involved.
    private static func settings(_ text: String) -> TunnelProfile? {
        let stand = Array(Data(repeating: 7, count: 32).base64EncodedString().utf8)
        let bytes = Array(text.utf8)
        var out: [UInt8] = []
        var cursor = 0
        for range in bytes.withUnsafeBytes({ SecretPlaceholder.ranges(in: $0) }) where range.lowerBound >= cursor {
            out += bytes[cursor ..< range.lowerBound]; out += stand; cursor = range.upperBound
        }
        out += bytes[cursor...]
        do { return try parseWgQuick(&out).profile } catch { return nil }
    }
}
