// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXUI

/// The hook review never runs anything: Convert edits the tunnel's own settings, and "Run anyway" is only a request the
/// owner carries out after saving (the administrator prompt and the daemon's consent pin live there).
@MainActor
private struct HookReviewTests {
    /// The DNS line names a server the fixture does not have, so that only Convert can have added it.
    private static let hookLines = """
    PostUp = resolvectl dns %i 10.77.0.53; ip route add 10.88.0.0/16 dev %i
    PostUp = iptables -A FORWARD -i %i -j ACCEPT
    PreDown = /usr/local/bin/notify --down

    """

    private func parsed() throws -> ParsedConfiguration {
        let text = try String(decoding: EditorFixtures.bytes("ipv6-dual-stack"), as: UTF8.self)
            .replacingOccurrences(of: "[Interface]\n", with: "[Interface]\n" + Self.hookLines)
        var bytes = Array(text.utf8)
        return try parseWgQuick(&bytes, name: "Home")
    }

    @Test func `the import review shows the exact hook lines and converts only what a setting replaces`() throws {
        let review = try ImportReviewModel(parsed: parsed())
        #expect(review.hooks.map(\.text) == [
            "resolvectl dns %i 10.77.0.53; ip route add 10.88.0.0/16 dev %i", "iptables -A FORWARD -i %i -j ACCEPT",
            "/usr/local/bin/notify --down",
        ])
        #expect(review.hooks[1].classification.tool == "iptables")
        #expect(review.profile.interface.dns.map(\.stringRepresentation) == ["10.77.0.1", "fd77:77::1"])
        review.convertHooks()
        #expect(review.hooks.map(\.text) == ["iptables -A FORWARD -i %i -j ACCEPT", "/usr/local/bin/notify --down"])
        #expect(review.profile.interface.dns.map(\.stringRepresentation) == ["10.77.0.1", "fd77:77::1", "10.77.0.53"])
        #expect(review.profile.peers[0].allowedIPs.map(\.stringRepresentation).contains("10.88.0.0/16"))
        #expect(review.hookChoice == .off && review.didConvertHooks)
    }

    @Test func `Run anyway is only a request; the profile keeps its hooks and nothing is consented`() throws {
        let review = try ImportReviewModel(parsed: parsed())
        review.hookChoice = .runAnyway
        #expect(review.profile.hooks.count == 3)
        #expect(review.profile.hooksConsentHash == HookLine.consentHash(of: review.profile.hooks))
    }

    @Test func `the editor's Convert changes the draft fields and the hooks together, and is an ordinary edit`() throws {
        let source = try parsed()
        let model = try ProfileEditorModel(profile: source.profile, secrets: source.secrets, allowsIncomplete: true)
        #expect(!model.isDirty && model.draft.hooks.count == 3)
        #expect(model.draft.dns == "10.77.0.1, fd77:77::1")
        model.convertHooks()
        #expect(model.isDirty)
        #expect(model.draft.dns == "10.77.0.1, fd77:77::1, 10.77.0.53")
        #expect(model.draft.peers[0].allowedIPs.texts.contains("10.88.0.0/16"))
        #expect(model.draft.hooks.map(\.text) == ["iptables -A FORWARD -i %i -j ACCEPT", "/usr/local/bin/notify --down"])
        let saved = try model.validatedProfile()
        #expect(saved.hooks.count == 2)
        #expect(saved.interface.dns.map(\.stringRepresentation) == ["10.77.0.1", "fd77:77::1", "10.77.0.53"])
    }

    @Test func `turning hooks off or asking to run them is a change until a save carries it out`() throws {
        let source = try parsed()
        let model = try ProfileEditorModel(profile: source.profile, secrets: source.secrets, allowsIncomplete: true)
        #expect(!model.isDirty)
        model.hooksRevokeRequested = true
        #expect(model.isDirty, "Cancel must ask: the approval is still in force")
        #expect(!model.requestDiscard())
        model.markSaved()
        #expect(!model.isDirty && !model.hooksRevokeRequested)
        model.hookChoice = .runAnyway
        #expect(model.isDirty)
        model.hookChoice = .off
        #expect(!model.isDirty)
        model.hookChoice = .runAnyway
        model.markSaved()
        #expect(!model.isDirty && model.hookChoice == .off)
    }

    @Test func `with several servers Convert gives the route to none of them, in the review and in the editor`() throws {
        let line = "ip route add 10.99.0.0/16 dev %i"
        let text = try String(decoding: EditorFixtures.bytes("multi-peer-split"), as: UTF8.self)
            .replacingOccurrences(of: "[Interface]\n", with: "[Interface]\nPostUp = \(line)\n")
        let review = try ImportReviewModel(parsed: parseWgQuick(Array(text.utf8), name: "Home"))
        let servers = review.profile.peers
        #expect(!review.warnings.contains { $0.code == .unsupportedSetting })
        review.convertHooks()
        #expect(review.profile.peers == servers && review.hooks.map(\.text) == [line])
        #expect(!review.didConvertHooks, "the review must not say that lines were converted")
        #expect(review.warnings.contains { $0.code == .unsupportedSetting && $0.line != nil })

        let source = try parseWgQuick(Array(text.utf8), name: "Home")
        let model = try ProfileEditorModel(profile: source.profile, secrets: source.secrets)
        let ranges = model.draft.peers.map(\.allowedIPs.texts)
        model.convertHooks()
        #expect(model.draft.peers.map(\.allowedIPs.texts) == ranges && model.draft.hooks.map(\.text) == [line])
        #expect(model.canSave && model.diagnostics(for: .summary).contains { $0.code == .unsupportedSetting })
    }

    @Test func `the editor's Convert adds a route once, also when the DNS change already added it`() throws {
        let text = try String(decoding: EditorFixtures.bytes("ipv6-dual-stack"), as: UTF8.self).replacingOccurrences(
            of: "[Interface]\n", with: "[Interface]\nPostUp = resolvectl dns %i 10.77.0.9; ip route add 10.77.0.9/32 dev %i\n",
        )
        let source = try parseWgQuick(Array(text.utf8), name: "Home")
        let model = try ProfileEditorModel(profile: source.profile, secrets: source.secrets, allowsIncomplete: true)
        model.draft.peers[0].allowedIPs = AllowedIPsModel(["0.0.0.0/0", "::/0"])
        model.draft.peers[0].allowedIPs.setPrivateNetworksExcluded(true)
        model.convertHooks()
        #expect(model.draft.hooks.isEmpty)
        #expect(model.draft.peers[0].allowedIPs.texts.filter { $0 == "10.77.0.9/32" }.count == 1)
    }

    @Test func `a changed hook text no longer matches the approved hash`() throws {
        let profile = try parsed().profile
        let approved = try #require(profile.hooksConsentHash)
        var edited = profile
        edited.hooks[2].text += " --quiet"
        #expect(edited.hooksConsentHash != approved)
    }
}
