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
    /// The buffer as the model has it: as it was opened, or as it was last applied.
    package private(set) var entry = ""
    /// While true, the private and preshared key values in `text` are replaced by ``EditorKeyMask/token``; they come back
    /// from the form's own secrets when the text is applied or the keys are shown.
    package private(set) var keysHidden = false
    /// Shown while the text view is open: why the text does not parse, why Save is blocked, or that lines of the imported file are
    /// not in the text.
    package private(set) var problems: [String] = []
    /// Shown in either view until the next Edit as Text or Save: warnings kept from applied text, or the text dropped.
    package private(set) var notice: [String] = []
    /// The parser's warnings about the text as it was last applied.
    private var warnings: [String] = []

    package init() {}

    /// The buffer differs from what the model holds.
    package var isEdited: Bool {
        isActive && text != entry
    }

    /// Opens the text view on the model's current tunnel. `hidingKeys` opens it with the key values masked, as the iPhone and
    /// iPad editor does; the Mac text view shows the file whole.
    package mutating func open(_ model: ProfileEditorModel, hidingKeys: Bool = false) throws {
        let full = try model.configurationForEditing()
        keysHidden = hidingKeys
        text = hidingKeys ? EditorKeyMask.hidden(full.text) : full.text
        entry = text
        problems = full.omitsOriginalLines ? [ExportCopy.originalLinesOmitted] : []
        notice = []
        warnings = []
        isActive = true
    }

    /// Shows the key values in the buffer, whatever was typed around them staying; a masked line that cannot be matched to a
    /// key of the form stays masked.
    package mutating func showKeys(_ model: ProfileEditorModel) {
        guard isActive, keysHidden else { return }
        let peers = Self.peerIDs(model)
        text = Self.revealed(text, model, peers)
        entry = Self.revealed(entry, model, peers)
        keysHidden = false
    }

    /// Masks the key values in the buffer again. Changed text is applied first, while a key typed into it is still there;
    /// text that does not parse stays shown as it is, with the problem listed.
    package mutating func hideKeys(_ model: ProfileEditorModel) {
        guard isActive, !keysHidden, !isEdited || apply(to: model) else { return }
        text = EditorKeyMask.hidden(text)
        entry = EditorKeyMask.hidden(entry)
        keysHidden = true
    }

    /// Applies the buffer to the model; false, with the problem listed, when it does not parse. Text that was only looked at
    /// changes nothing, so what the tunnel keeps of the imported file stays.
    package mutating func apply(to model: ProfileEditorModel) -> Bool {
        guard isEdited else {
            problems = warnings
            return true
        }
        var bytes = Array((keysHidden ? Self.revealed(text, model, Self.peerIDs(model)) : text).utf8)
        do {
            warnings = try MacTunnelProblems.lines(model.applyConfigurationText(&bytes))
            problems = warnings
            // After a save that fails, the first text typed back is an edit again.
            entry = text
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

    /// Save from the text view was refused by the model's own checks: list them under the text. The text holds no
    /// on-demand settings, so a problem in the iPhone and iPad list names the section of the form to go back to.
    package mutating func saveBlocked(_ model: ProfileEditorModel) {
        problems += MacTunnelProblems.lines(model.diagnostics.map(\.diagnostic), nameIsEmpty: model.draft.name.isEmpty)
        if model.iosOnDemandEdited {
            problems += model.iosOnDemand.issues.map { IOSOnDemandStrings.listProblem($0.message) }
        }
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

    /// Each server's public key as entered, and the first row that has it.
    private static func peerIDs(_ model: ProfileEditorModel) -> [String: UUID] {
        Dictionary(model.draft.peers.map { (ProfileEditorModel.entered($0.publicKey), $0.id) }) { first, _ in first }
    }

    private static func revealed(_ text: String, _ model: ProfileEditorModel, _ peers: [String: UUID]) -> String {
        EditorKeyMask.revealed(
            text,
            privateKey: { model.privateKeyForField() },
            presharedKey: { publicKey in
                peers[publicKey].flatMap { model.presharedKeyForField(peerID: $0) }
            },
        )
    }
}

/// Masks and unmasks the key values of a WireGuard file's text. The mask is line based and knows nothing else about the
/// format: a `PrivateKey` or `PresharedKey` line's value becomes ``token``, its spacing and trailing comment staying; a masked
/// `PresharedKey` is matched to its server by the `PublicKey` of its own `[Peer]` section.
package enum EditorKeyMask {
    package static let token = "••••••••••••"

    /// `text` with every private and preshared key value masked.
    package static func hidden(_ text: String) -> String {
        mapValues(text) { name, value, _ in
            secretNames.contains(name) && !value.isEmpty && value != token ? token : nil
        }
    }

    /// `text` with each masked key value replaced by the key it stands for: the private key, or the preshared key of the server
    /// whose public key is in the same section. A masked line with no such key is left as it is, so the parser names it.
    package static func revealed(_ text: String, privateKey: () -> String?, presharedKey: (String) -> String?) -> String {
        mapValues(text) { name, value, section in
            guard value == token else { return nil }
            switch name {
            case "privatekey": return privateKey()
            case "presharedkey": return section.publicKey.flatMap(presharedKey)
            default: return nil
            }
        }
    }

    private static let secretNames: Set<String> = ["privatekey", "presharedkey"]

    /// What a line's section is: its `PublicKey` value, when it has one.
    private struct Section {
        var publicKey: String?
    }

    /// Calls `transform` with each `Name = value` line's lower-cased name, its trimmed value and its section; a non-nil result
    /// replaces the value. Everything else, comments included, is kept as it is. Lines are split at line feeds by scalar, as the
    /// parser splits them, so a CRLF line is a line too.
    private static func mapValues(_ text: String, _ transform: (String, String, Section) -> String?) -> String {
        let lines = text.unicodeScalars.split(separator: "\n", omittingEmptySubsequences: false).map { String($0) }
        var sections = [Section()]
        var sectionOfLine: [Int] = []
        for line in lines {
            if line.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("[") {
                sections.append(Section())
            } else if let (name, value) = split(line), name == "publickey", sections[sections.count - 1].publicKey == nil {
                sections[sections.count - 1].publicKey = String(line[value])
            }
            sectionOfLine.append(sections.count - 1)
        }
        return lines.enumerated().map { index, line in
            guard let (name, value) = split(line),
                  let replacement = transform(name, String(line[value]), sections[sectionOfLine[index]]) else { return line }
            return line.replacingCharacters(in: value, with: replacement)
        }.joined(separator: "\n")
    }

    /// The name and the place of the value in a line; nil for a line without `=` before its comment.
    private static func split(_ line: String) -> (name: String, value: Range<String.Index>)? {
        let scalars = line.unicodeScalars
        let content = scalars[..<(scalars.firstIndex(of: "#") ?? scalars.endIndex)]
        guard let equals = content.firstIndex(of: "=") else { return nil }
        let space = CharacterSet.whitespacesAndNewlines
        let rest = content[content.index(after: equals)...]
        let start = rest.firstIndex { !space.contains($0) } ?? rest.endIndex
        let end = rest.lastIndex { !space.contains($0) }.map { rest.index(after: $0) } ?? start
        return (String(content[..<equals]).trimmingCharacters(in: .whitespaces).lowercased(), start ..< end)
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
