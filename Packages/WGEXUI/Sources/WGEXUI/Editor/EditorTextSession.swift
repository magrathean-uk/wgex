// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// The Edit as Text state of one Edit screen, on every platform that has one (the Mac sheet and the iPhone and iPad editor):
/// the buffer, its problems, and a notice that outlives the text view. Every way out of the text view (back to the form,
/// Save, close, app or window deactivation) drops the buffer; text that parses is kept in the form, and text the app had to
/// drop unparsed is announced instead of vanishing.
package struct EditorTextSession {
    package private(set) var isActive = false
    /// The editor's buffer; holds the keys only while `isActive`, and only as typed once they are shown (see `keysHidden`).
    package var text = ""
    package private(set) var entry = ""
    /// While true, the private and preshared key values in `text` are replaced by ``EditorKeyMask/token``; they come back
    /// from the form's own secrets when the text is applied or the keys are shown.
    package private(set) var keysHidden = false
    /// Shown while the text view is open: why the text does not parse, or why Save is blocked.
    package private(set) var problems: [String] = []
    /// Shown in either view until the next Edit as Text or Save: warnings kept from applied text, or the text dropped.
    package private(set) var notice: [String] = []

    package init() {}

    /// The buffer differs from what Edit as Text opened with.
    package var isEdited: Bool {
        isActive && text != entry
    }

    /// Opens the text view on the model's current tunnel. `hidingKeys` opens it with the key values masked, as the iPhone and
    /// iPad editor does; the Mac text view shows the file whole.
    package mutating func open(_ model: ProfileEditorModel, hidingKeys: Bool = false) throws {
        let full = try model.configurationTextForEditing()
        keysHidden = hidingKeys
        text = hidingKeys ? EditorKeyMask.hidden(full) : full
        entry = text
        problems = []
        notice = []
        isActive = true
    }

    /// Shows the key values in the buffer, whatever was typed around them staying; a masked line that cannot be matched to a
    /// key of the form stays masked.
    package mutating func showKeys(_ model: ProfileEditorModel) {
        guard isActive, keysHidden else { return }
        text = Self.revealed(text, model)
        entry = Self.revealed(entry, model)
        keysHidden = false
    }

    /// Masks the key values in the buffer again.
    package mutating func hideKeys() {
        guard isActive, !keysHidden else { return }
        text = EditorKeyMask.hidden(text)
        entry = EditorKeyMask.hidden(entry)
        keysHidden = true
    }

    /// Applies the buffer to the model; false, with the problem listed, when it does not parse.
    package mutating func apply(to model: ProfileEditorModel) -> Bool {
        var bytes = Array((keysHidden ? Self.revealed(text, model) : text).utf8)
        do {
            problems = try MacTunnelProblems.lines(model.applyConfigurationText(&bytes))
            return true
        } catch {
            problems = EditorTextProblems.lines(error)
            return false
        }
    }

    /// Back to the form: only when the text parses; otherwise the text view stays and lists the problem.
    package mutating func returnToForm(_ model: ProfileEditorModel) -> Bool {
        guard apply(to: model) else { return false }
        notice = problems
        close()
        return true
    }

    /// The app or the window went away: text that parses is kept in the form; text that does not is dropped and said so.
    package mutating func leave(_ model: ProfileEditorModel) {
        guard isActive else { return }
        notice = apply(to: model) ? problems : [MacStrings.textChangesDiscarded] + problems
        close()
    }

    /// Save from the text view was refused by the model's own checks: list them under the text.
    package mutating func saveBlocked(_ model: ProfileEditorModel) {
        problems += MacTunnelProblems.lines(model.diagnostics.map(\.diagnostic), nameIsEmpty: model.draft.name.isEmpty)
    }

    /// A save went through: nothing is left to announce.
    package mutating func saved() {
        notice = []
        close()
    }

    /// Drops the buffer and leaves the text view.
    package mutating func close() {
        text = ""
        entry = ""
        keysHidden = false
        isActive = false
    }

    private static func revealed(_ text: String, _ model: ProfileEditorModel) -> String {
        EditorKeyMask.revealed(
            text,
            privateKey: { model.privateKeyForField() },
            presharedKey: { publicKey in
                model.draft.peers.first { $0.publicKey == publicKey }.flatMap { model.presharedKeyForField(peerID: $0.id) }
            },
        )
    }
}

/// Masks and unmasks the key values of a WireGuard file's text. The mask is line based and knows nothing else about the
/// format: a `PrivateKey` or `PresharedKey` line's value becomes ``token``; a masked `PresharedKey` is matched to its server
/// by the `PublicKey` of its own `[Peer]` section.
package enum EditorKeyMask {
    package static let token = "••••••••••••"

    /// `text` with every private and preshared key value masked.
    package static func hidden(_ text: String) -> String {
        mapLines(text) { name, prefix, value, _ in
            secretNames.contains(name) && !value.isEmpty && value != token ? prefix + token : nil
        }
    }

    /// `text` with each masked key value replaced by the key it stands for: the private key, or the preshared key of the server
    /// whose public key is in the same section. A masked line with no such key is left as it is, so the parser names it.
    package static func revealed(_ text: String, privateKey: () -> String?, presharedKey: (String) -> String?) -> String {
        mapLines(text) { name, prefix, value, section in
            guard value == token else { return nil }
            switch name {
            case "privatekey": return privateKey().map { prefix + $0 }
            case "presharedkey": return section.publicKey.flatMap(presharedKey).map { prefix + $0 }
            default: return nil
            }
        }
    }

    private static let secretNames: Set<String> = ["privatekey", "presharedkey"]

    /// What a line's section is: its `PublicKey` value, when it has one.
    private struct Section {
        var publicKey: String?
    }

    /// Calls `transform` with each `Name = value` line's lower-cased name, the text up to and including `= `, its trimmed value
    /// and its section; a non-nil result replaces the line. Other lines, comments included, are kept as they are.
    private static func mapLines(_ text: String, _ transform: (String, String, String, Section) -> String?) -> String {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var sections = [Section()]
        var sectionOfLine: [Int] = []
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("[") {
                sections.append(Section())
            } else if let (name, _, value) = split(line), name == "publickey", sections[sections.count - 1].publicKey == nil {
                sections[sections.count - 1].publicKey = value
            }
            sectionOfLine.append(sections.count - 1)
        }
        return lines.enumerated().map { index, line in
            guard !line.trimmingCharacters(in: .whitespaces).hasPrefix("#"), let (name, prefix, value) = split(line) else { return line }
            return transform(name, prefix, value, sections[sectionOfLine[index]]) ?? line
        }.joined(separator: "\n")
    }

    private static func split(_ line: String) -> (name: String, prefix: String, value: String)? {
        guard let equals = line.firstIndex(of: "=") else { return nil }
        let name = line[..<equals].trimmingCharacters(in: .whitespaces).lowercased()
        let value = line[line.index(after: equals)...].trimmingCharacters(in: .whitespaces)
        return (name, String(line[...equals]) + " ", value)
    }
}

/// Plain-word lines for text that does not parse: a lead line, then each parser problem with its line number.
package enum EditorTextProblems {
    package static func lines(_ error: ConfigParseError) -> [String] {
        switch error {
        case .invalidUTF8: return [MacStrings.textIsNotAConfiguration, EditorStrings.invalidUTF8]
        case let .diagnostics(issues):
            let details = issues.filter { $0.severity == .error }.map { issue in
                let text = MacTunnelProblems.text(issue)
                return issue.line.map { MacStrings.line(String($0)) + ": " + text } ?? text
            }
            return [MacStrings.textIsNotAConfiguration] + details
        }
    }
}
