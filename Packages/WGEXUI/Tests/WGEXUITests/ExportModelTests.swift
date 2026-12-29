// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXUI

private struct ExportModelTests {
    @Test(arguments: [
        "single-peer-full-tunnel",
        "multi-peer-split",
        "ipv6-dual-stack",
        "crlf-bom",
        "comments-and-whitespace",
        "server-two-peers",
    ])
    func `lossless export preserves fixture bytes and public output contains no keys`(_ fixture: String) throws {
        let parsed = try EditorFixtures.parsed(fixture)
        let model = ExportModel(parsed: consume parsed)
        let leaked = try EditorFixtures.containsSecret(model.shareableText)
        #expect(!leaked)
        #expect(model.shareableText.contains("$WGEX_SECRET:"))
        model.request(.file); model.confirm()
        let exported = try model.confirmedFileText()
        let expected = try EditorFixtures.bytes(fixture)
        let matches = exported.bytes.withUnsafeBytes { $0.elementsEqual(expected) }
        #expect(matches)
        let leakedDescription = try EditorFixtures.containsSecret(model.description + String(reflecting: model))
        #expect(!leakedDescription)
        #expect(Mirror(reflecting: model).children.isEmpty)
        #expect(model.suggestedFilename.hasSuffix(".conf"))
    }

    @Test
    func `the suggested file name says which tunnel it holds and cannot hide or move anything`() {
        #expect(ExportModel.filename(forTunnelNamed: "Home") == "Home.conf")
        #expect(ExportModel.filename(forTunnelNamed: "Büro 2") == "Büro 2.conf")
        // Separators would leave the chosen folder; bidirectional and control characters would disguise the name.
        #expect(ExportModel.filename(forTunnelNamed: "a/b\\c:d") == "a_b_c_d.conf")
        #expect(ExportModel.filename(forTunnelNamed: "Home\u{202E}fnoc.exe") == "Home_fnoc.exe.conf")
        #expect(ExportModel.filename(forTunnelNamed: "line\nbreak\u{2028}x") == "line_break_x.conf")
        for unusable in ["", "   ", "///", ".hidden", String(repeating: "n", count: 201)] {
            #expect(ExportModel.filename(forTunnelNamed: unusable) == "tunnel.conf")
        }
    }

    @Test
    func `QR payload is exactly normalised wg quick text`() throws {
        let parsed = try EditorFixtures.parsed()
        let expected = try serialiseWgQuick(parsed.profile, secrets: parsed.secrets)
        let model = ExportModel(parsed: consume parsed)
        model.request(.qr); model.confirm()
        let payload = try model.confirmedQRPayload()
        let equal = payload.bytes.constantTimeEquals(expected.bytes)
        #expect(equal)
    }

    @Test
    func `grants are explicit purpose bound cancelled and single use`() throws {
        let parsed = try EditorFixtures.parsed()
        let model = ExportModel(parsed: consume parsed)
        #expect(throws: ExportError.confirmationRequired) { _ = try model.confirmedFileText() }
        model.request(.qr)
        #expect(throws: ExportError.confirmationRequired) { _ = try model.confirmedQRPayload() }
        model.confirm()
        #expect(throws: ExportError.confirmationRequired) { _ = try model.confirmedFileText() }
        _ = try model.confirmedQRPayload()
        #expect(throws: ExportError.confirmationRequired) { _ = try model.confirmedQRPayload() }
        model.request(.file); model.confirm(); model.cancel()
        #expect(throws: ExportError.confirmationRequired) { _ = try model.confirmedFileText() }
    }

    @Test
    func `edited profiles export the original with the edit in place`() throws {
        let parsed = try EditorFixtures.parsed()
        let editor = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        editor.draft.name = "Edited"
        editor.draft.mtu = "1400"
        let profile = try editor.validatedProfile()
        #expect(profile.original == parsed.profile.original)
        let imported = try exportOriginalWgQuick(parsed.original, secrets: parsed.secrets).bytes
            .withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        let model = try ExportModel(profile: profile, secrets: editor.makeSecrets())
        #expect(model.fidelity == .originalWithEdits)
        model.request(.file); model.confirm()
        let text = try model.confirmedFileText().bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        // The imported file stays as it was except the MTU line, which says what the form says now.
        #expect(imported.components(separatedBy: "MTU = 1380\n").count == 2)
        let edited = imported.replacingOccurrences(of: "MTU = 1380\n", with: "MTU = 1400\n")
        let matches = text == edited // a Boolean, so that a failure prints no configuration
        #expect(matches)
    }

    @Test(arguments: [ExportModel.Purpose.file, .qr])
    func `mixed peer PSKs survive confirmed export and reimport`(_ purpose: ExportModel.Purpose) throws {
        let parsed = try EditorFixtures.parsed("server-two-peers")
        let originalKey = try #require(parsed.profile.secrets.presharedKeys[parsed.profile.peers[0].publicKey])
        let originalBytes = try parsed.secrets.withKey(originalKey) { Array($0) }
        let publicKeys = parsed.profile.peers.map(\.publicKey)
        let model = ExportModel(parsed: consume parsed)
        let leaked = try EditorFixtures.containsSecret(model.shareableText)
        #expect(!leaked)
        #expect(model.shareableText.contains("$WGEX_SECRET:"))
        model.request(purpose); model.confirm()
        let output = try purpose == .file ? model.confirmedFileText() : model.confirmedQRPayload()
        var bytes = output.bytes.withUnsafeBytes { Array($0) }
        let imported = try parseWgQuick(&bytes)
        #expect(imported.profile.peers.map(\.publicKey) == publicKeys)
        let importedKey = try #require(imported.profile.secrets.presharedKeys[publicKeys[0]])
        #expect(try imported.secrets.withKey(importedKey) { Array($0) } == originalBytes)
        #expect(imported.profile.secrets.presharedKeys[publicKeys[1]] == nil)
    }

    @Test
    func `rotating a PSK puts the new key in the original's own line`() throws {
        let parsed = try EditorFixtures.parsed("server-two-peers")
        let editor = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        let peerID = editor.draft.peers[0].id
        let oldKey = try #require(editor.presharedKeyForField(peerID: peerID))
        editor.rotatePresharedKey(peerID: peerID)
        let newKey = try #require(editor.presharedKeyForField(peerID: peerID))
        let profile = try editor.validatedProfile()
        let secrets = try editor.makeSecrets()
        let model = ExportModel(profile: profile, secrets: consume secrets)
        #expect(model.fidelity == .originalWithEdits)
        model.request(.file); model.confirm()
        let output = try model.confirmedFileText()
        let text = output.bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        #expect(text.contains("PresharedKey = \(newKey)"))
        #expect(!text.contains(oldKey))
    }
}
