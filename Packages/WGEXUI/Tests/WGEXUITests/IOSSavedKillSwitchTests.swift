// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXUI

/// The app turns a chosen kill switch on after the first connection, also while a page still holds the earlier policy.
private struct IOSSavedKillSwitchTests {
    private func opened() throws -> (ProfileEditorModel, TunnelProfile, stored: TunnelProfile) {
        let parsed = try EditorFixtures.parsed()
        var profile = parsed.profile
        profile.protection.killSwitch = false
        let editor = try ProfileEditorModel(profile: profile, secrets: parsed.secrets)
        var stored = profile
        stored.protection.killSwitch = true
        return (editor, profile, stored)
    }

    @Test
    func `an editor that left the kill switch alone saves the stored one`() throws {
        let (editor, draft, stored) = try opened()
        #expect(editor.keepingSavedKillSwitch(draft, stored: stored).protection.killSwitch)
        #expect(!editor.keepingSavedKillSwitch(draft, stored: nil).protection.killSwitch)
    }

    @Test
    func `a kill switch changed in the editor is saved as chosen`() throws {
        let (editor, draft, _) = try opened()
        var chosen = draft
        chosen.protection.killSwitch = true
        #expect(editor.keepingSavedKillSwitch(chosen, stored: draft).protection.killSwitch)
    }

    @Test
    func `an edited protection page does not write back the kill switch it opened with`() throws {
        let (_, profile, stored) = try opened()
        var draft = IOSProtectionDraft(profile: profile)
        draft.dnsPolicy = .systemDefault
        let saved = draft.committed(over: stored.protection)
        #expect(saved.killSwitch)
        #expect(saved.dnsPolicy == .systemDefault)
    }
}
