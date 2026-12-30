// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXUI

/// Edit as Text on every platform (owner decision 3a): the session is shared by the Mac sheet and the iPhone and iPad editor.
@MainActor
private struct EditorTextSessionTests {
    private func editor(_ fixture: String = "multi-peer-split") throws -> ProfileEditorModel {
        let parsed = try EditorFixtures.parsed(fixture)
        return try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets, allowsIncomplete: true)
    }

    private func keyLines(_ text: String) -> [Substring] {
        text.split(separator: "\n").filter { $0.hasPrefix("PrivateKey") || $0.hasPrefix("PresharedKey") }
    }

    @Test func `the text opens with every key masked and no key anywhere in it`() throws {
        let model = try editor()
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        #expect(session.isActive && session.keysHidden)
        #expect(session.text.contains("[Interface]"))
        #expect(try !EditorFixtures.containsSecret(session.text))
        let lines = keyLines(session.text)
        #expect(!lines.isEmpty)
        #expect(lines.allSatisfy { $0.hasSuffix(EditorKeyMask.token) })
        #expect(!session.isEdited)
    }

    @Test func `the Mac text view still opens with the keys shown`() throws {
        var session = EditorTextSession()
        try session.open(editor())
        #expect(!session.keysHidden)
        #expect(try EditorFixtures.containsSecret(session.text))
    }

    @Test func `showing the keys brings back exactly the keys of the form, and hiding masks them again`() throws {
        let model = try editor()
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        let hidden = session.text
        session.showKeys(model)
        #expect(!session.keysHidden && !session.isEdited)
        #expect(try session.text == (model.configurationTextForEditing()))
        #expect(try EditorFixtures.containsSecret(session.text))
        session.hideKeys(model)
        #expect(session.text == hidden && session.keysHidden && !session.isEdited)
    }

    @Test(arguments: ["PrivateKey", "PresharedKey"], ["", "# my note\n"])
    func `a key replaced in shown text survives Hide Keys`(name: String, note: String) throws {
        let model = try editor()
        let other = ProfileEditorModel()
        other.generateKeypair()
        let replacement = try #require(other.privateKeyForField())
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        session.showKeys(model)
        let line = try #require(keyLines(session.text).first { $0.hasPrefix(name) })
        session.text = session.text.replacingOccurrences(of: String(line), with: "\(name) = \(replacement)") + note
        session.hideKeys(model)
        #expect(session.keysHidden && !session.isEdited && !session.text.contains(replacement))
        #expect(model.isDirty)
        session.showKeys(model)
        #expect(session.text.contains("\(name) = \(replacement)") && session.text.hasSuffix(note))
        let returned = session.returnToForm(model)
        #expect(returned)
        #expect(try model.configurationTextForEditing().contains("\(name) = \(replacement)"))
    }

    @Test func `Hide Keys leaves text that does not parse shown, with its problem`() throws {
        let model = try editor()
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        session.showKeys(model)
        let typed = session.text + "NotASetting\n"
        session.text = typed
        session.hideKeys(model)
        #expect(!session.keysHidden && session.text == typed && session.isEdited)
        #expect(session.problems.first == MacStrings.textIsNotAConfiguration)
    }

    @Test func `applying hidden text keeps the keys, the servers and every field`() throws {
        let model = try editor()
        let draft = model.draft
        let privateKey = model.privateKeyForField()
        let presharedKeys = model.draft.peers.map { model.presharedKeyForField(peerID: $0.id) }
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        let returned = session.returnToForm(model)
        #expect(returned)
        #expect(!session.isActive && session.text.isEmpty && session.notice.isEmpty)
        #expect(model.draft == draft)
        #expect(model.privateKeyForField() == privateKey)
        #expect(model.draft.peers.map { model.presharedKeyForField(peerID: $0.id) } == presharedKeys)
    }

    @Test func `the text shows the comments the tunnel keeps, and only looking at it changes nothing`() throws {
        let model = try editor()
        let original = try #require(model.sourceProfile.original)
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        #expect(session.text.hasPrefix("# WGEX TEST FIXTURE"))
        let returned = session.returnToForm(model)
        #expect(returned && !model.isDirty)
        #expect(model.sourceProfile.original == original)
    }

    @Test func `the text says when the edits cannot be put into the imported file`() throws {
        let model = try editor()
        model.draft.peers.reverse()
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        #expect(session.text.hasPrefix("[Interface]"))
        #expect(session.problems == [ExportCopy.originalLinesOmitted])
    }

    @Test func `a comment typed in the text is an unsaved change and is there when the text opens again`() throws {
        let model = try editor()
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        session.text += "# my note\n"
        let returned = session.returnToForm(model)
        #expect(returned && model.isDirty)
        try session.open(model, hidingKeys: true)
        #expect(session.text.hasSuffix("# my note\n"))
        session.close()
        model.markSaved()
        #expect(!model.isDirty)
    }

    @Test func `a masked preshared key follows its server when the servers are reordered in the text`() throws {
        let model = try editor()
        let withKeys = model.draft.peers.filter { model.presharedKeyForField(peerID: $0.id) != nil }
        try #require(withKeys.count >= 1)
        let expected = Dictionary(uniqueKeysWithValues: withKeys.map { ($0.publicKey, model.presharedKeyForField(peerID: $0.id)) })
        let order = model.draft.peers.map(\.publicKey)
        try #require(Set(order).count >= 2)
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        let parts = session.text.components(separatedBy: "[Peer]")
        session.text = ([parts[0]] + parts.dropFirst().reversed()).joined(separator: "[Peer]")
        #expect(session.isEdited)
        let returned = session.returnToForm(model)
        #expect(returned)
        #expect(model.draft.peers.map(\.publicKey) == Array(order.reversed()))
        for peer in model.draft.peers {
            #expect(model.presharedKeyForField(peerID: peer.id) == expected[peer.publicKey] ?? nil)
        }
    }

    @Test func `a key typed over a mask is used as typed`() throws {
        let model = try editor()
        let other = ProfileEditorModel()
        other.generateKeypair()
        let replacement = try #require(other.privateKeyForField())
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        session.text = session.text.replacingOccurrences(of: "PrivateKey = \(EditorKeyMask.token)", with: "PrivateKey = \(replacement)")
        #expect(session.isEdited)
        let returned = session.returnToForm(model)
        #expect(returned)
        #expect(model.privateKeyForField() == replacement)
    }

    @Test func `a mask that matches no key is reported by the parser, with its line, and changes nothing`() throws {
        let model = try editor()
        let draft = model.draft
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        let peerKey = try #require(model.draft.peers.first { model.presharedKeyForField(peerID: $0.id) != nil }?.publicKey)
        session.text = session.text.replacingOccurrences(of: "PublicKey = \(peerKey)", with: "PublicKey = \(peerKey.prefix(10))")
        let returned = session.returnToForm(model)
        #expect(!returned)
        #expect(session.isActive, "The text view stays")
        #expect(session.problems.first == MacStrings.textIsNotAConfiguration)
        #expect(session.problems.count > 1)
        #expect(model.draft == draft)
    }

    @Test func `hook lines are kept but not run, in the text and in the form`() throws {
        let model = try editor()
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        session.text = session.text.replacingOccurrences(of: "[Interface]\n", with: "[Interface]\nPostUp = echo up\n")
        let returned = session.returnToForm(model)
        #expect(returned)
        #expect(session.notice == [MacStrings.commandsAreKeptButNotRun])
        #expect(!session.isActive)
        #expect(try model.configurationTextForEditing().contains("PostUp = echo up"))
        #expect(model.sourceProfile.hooks.contains { $0.text.contains("echo up") && $0.retained })
        #expect(MacStrings.textHooksNote.contains("Run anyway"))
    }

    /// The save after `apply` can fail with the text view still open; what the screen then shows is what the next Save applies.
    @Test func `the first text typed back after an applied edit is applied again`() throws {
        let model = try editor("ipv6-dual-stack")
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        let first = session.text
        session.text = first.replacingOccurrences(of: "MTU = 1380", with: "MTU = 1400")
        let edited = session.apply(to: model)
        #expect(edited && model.draft.mtu == "1400")
        #expect(session.isActive && !session.isEdited && model.isDirty)
        session.text = first
        let restored = session.apply(to: model)
        #expect(restored && model.draft.mtu == "1380")
    }

    @Test func `a command removed for its key stays removed when another line of the text is edited`() throws {
        let key = try #require(EditorFixtures.keys().last)
        let commands = "PostUp = /opt/notify up\nPostUp = wg set %i peer X preshared-key <(echo \(key))\n"
        let file = try String(decoding: EditorFixtures.bytes(), as: UTF8.self)
            .replacingOccurrences(of: "[Interface]\n", with: "[Interface]\n" + commands)
        let parsed = try parseWgQuick(Array(file.utf8), name: "Home")
        let approved = try #require(parsed.profile.hooksConsentHash)
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets, allowsIncomplete: true)
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        #expect(session.text.contains("<(echo $WGEX_REDACTED$)"))
        session.text = session.text.replacingOccurrences(of: "MTU = 1380", with: "MTU = 1400")
        let returned = session.returnToForm(model)
        #expect(returned)
        #expect(try model.validatedProfile().hooksConsentHash == approved, "the approval of the other command stands")
        #expect(try model.validatedProfile().hooks.map(\.retained) == [true, false])
        // The file's own lines are still there, also after a further edit in the form.
        model.draft.mtu = "1390"
        #expect(try planWgQuickExport(model.validatedProfile()).fidelity == .originalWithEdits)
        try session.open(model, hidingKeys: true)
        #expect(session.problems.isEmpty && session.text.hasPrefix("# WGEX TEST FIXTURE"))
    }

    @Test func `adding and removing Table off in the text changes the tunnel`() throws {
        let model = try editor()
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        session.text = session.text.replacingOccurrences(of: "[Interface]\n", with: "[Interface]\nTable = off\n")
        let added = session.returnToForm(model)
        #expect(added && model.isDirty)
        #expect(try model.validatedProfile().interface.installsNoRoutes)
        try session.open(model, hidingKeys: true)
        #expect(session.text.contains("Table = off\n"))
        session.text = session.text.replacingOccurrences(of: "Table = off\n", with: "")
        let removed = session.returnToForm(model)
        #expect(removed)
        #expect(try !model.validatedProfile().interface.installsNoRoutes)
    }
}

private extension EditorTextSessionTests {
    @Test func `text that does not parse lists the same problems as the Mac, with line numbers`() throws {
        let model = try editor()
        let key = model.privateKeyForField()
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        session.text = "[Interface]\nAddress = 10.0.0.2/32\n"
        let applied = session.apply(to: model)
        #expect(!applied)
        #expect(session.problems.first == MacStrings.textIsNotAConfiguration)
        var bytes = Array(session.text.utf8)
        let error = #expect(throws: ConfigParseError.self) { try model.applyConfigurationText(&bytes) }
        #expect(try session.problems == EditorTextProblems.lines(#require(error)))
        #expect(model.privateKeyForField() == key)
    }

    @Test func `leaving drops the buffer, keeps text that parses and announces text that does not`() throws {
        let model = try editor()
        var session = EditorTextSession()
        try session.open(model, hidingKeys: true)
        session.text = "not a configuration"
        session.leave(model)
        #expect(!session.isActive && session.text.isEmpty && session.entry.isEmpty && !session.keysHidden)
        #expect(session.notice.first == MacStrings.textChangesDiscarded)
        try session.open(model, hidingKeys: true)
        #expect(session.notice.isEmpty)
        session.leave(model)
        #expect(!session.isActive && session.text.isEmpty)
    }

    @Test func `the key mask only touches key values and leaves comments and other lines alone`() {
        let text = "[Interface]\n# PrivateKey = keep me\nPrivateKey = abc\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = P1\nPresharedKey = xyz\n"
        let hidden = EditorKeyMask.hidden(text)
        #expect(hidden ==
            "[Interface]\n# PrivateKey = keep me\nPrivateKey = \(EditorKeyMask.token)\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = P1\nPresharedKey = \(EditorKeyMask.token)\n")
        #expect(EditorKeyMask.hidden(hidden) == hidden)
        let revealed = EditorKeyMask.revealed(hidden, privateKey: { "abc" }, presharedKey: { $0 == "P1" ? "xyz" : nil })
        #expect(revealed == text)
        let unmatched = EditorKeyMask.revealed(hidden, privateKey: { nil }, presharedKey: { _ in nil })
        #expect(unmatched == hidden, "A mask with no key stays")
        // An imported file's own spacing, line ends and trailing comments stay around the value.
        let odd = EditorKeyMask.hidden("PrivateKey=abc=  # the laptop\r\nPresharedKey =\txyz#x\r\n")
        #expect(odd == "PrivateKey=\(EditorKeyMask.token)  # the laptop\r\nPresharedKey =\t\(EditorKeyMask.token)#x\r\n")
    }

    // MARK: The iPhone and iPad view

    private func source(_ path: String) throws -> String {
        try String(
            contentsOf: URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
                .appending(path: "Sources/WGEXUI/\(path)"),
            encoding: .utf8,
        )
    }

    @Test func `the iPhone and iPad editor has a text mode on the shared session, keys hidden, with a way back`() throws {
        let text = try source("Editor/ProfileEditorForm+Text.swift")
        for marker in [
            "textSession.open(model, hidingKeys: true)", "\"configurationText\"", "\"editAsText\"", "\"editAsForm\"", "\"showKeys\"",
            "textSession.returnToForm(model)", "textSession.showKeys(model)", "textSession.hideKeys(model)", ".privacySensitive()",
            "model.canEditAsText", "textSession.notice",
        ] {
            #expect(text.contains(marker), "\(marker)")
        }
        let form = try source("Editor/ProfileEditorForm.swift")
        for marker in [
            "EditorTextSession()", "textSession.leave(model)", "textSession.close()", "textSession.apply(to: model)",
            "textSession.saveBlocked(model)", "textSession.saved()", "textEntrySection", "textSession.isEdited",
        ] {
            #expect(form.contains(marker), "\(marker)")
        }
        #expect(!form.contains("MacTextSession"), "The iPhone editor uses the shared session, not a Mac name")
        #expect(!text.contains("MacStrings.textHooksNote"), "Run anyway exists only on the Mac")
        #expect(text.contains(#".wgexControl(.editor, "showKeys", label: keysTitle)"#), "spoken as it reads")
    }

    @Test func `the Mac names are aliases of the shared session`() throws {
        let mac = try source("Screens/Mac/MacEditAsTextView.swift")
        #expect(mac.contains("typealias MacTextSession = EditorTextSession"))
        #expect(!mac.contains("struct MacTextSession"))
    }
}
