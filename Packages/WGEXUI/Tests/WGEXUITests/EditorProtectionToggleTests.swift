// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXUI

/// Owner decisions of 20 Dec 2026: the kill switch and always-on lockdown are per-tunnel options in the editor.
@MainActor
private struct EditorProtectionToggleTests {
    private func editor() throws -> ProfileEditorModel {
        let parsed = try EditorFixtures.parsed("multi-peer-split")
        return try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets, allowsIncomplete: true)
    }

    @Test func `a new tunnel starts with the kill switch and lockdown off`() {
        let model = ProfileEditorModel(allowsIncomplete: true)
        #expect(!model.draft.protection.killSwitch)
        #expect(!model.draft.protection.alwaysOnLockdown)
        #expect(!model.draft.protection.killSwitchSwitchIsOn)
        #expect(model.draft.protection.killSwitchSwitchIsEditable)
    }

    @Test func `an imported tunnel starts off too`() throws {
        let model = try editor()
        #expect(!model.draft.protection.killSwitch && !model.draft.protection.alwaysOnLockdown)
    }

    @Test func `both options reach the saved profile`() throws {
        let model = try editor()
        model.draft.protection.chooseKillSwitch(true)
        model.draft.protection.alwaysOnLockdown = true
        let saved = try model.validatedProfile()
        #expect(saved.protection.killSwitch)
        #expect(saved.protection.alwaysOnLockdown)
        model.draft.protection.alwaysOnLockdown = false
        model.draft.protection.chooseKillSwitch(false)
        let off = try model.validatedProfile()
        #expect(!off.protection.killSwitch && !off.protection.alwaysOnLockdown, "An explicit off survives")
    }

    @Test func `lockdown shows the kill switch on and does not let it be turned off`() {
        var policy = ProtectionPolicy(ipv6Policy: .tunnel)
        policy.alwaysOnLockdown = true
        #expect(policy.killSwitchSwitchIsOn)
        #expect(!policy.killSwitchSwitchIsEditable)
        policy.chooseKillSwitch(true)
        #expect(!policy.killSwitch, "The choice is ignored while lockdown forces it")
        policy.alwaysOnLockdown = false
        #expect(!policy.killSwitchSwitchIsOn)
        policy.chooseKillSwitch(true)
        #expect(policy.killSwitchSwitchIsOn)
        #expect(policy.killSwitch)
    }

    @Test func `on iPhone the one Kill switch shows what the tunnel will do and can be turned off again`() {
        var policy = ProtectionPolicy(ipv6Policy: .tunnel)
        #expect(!policy.phoneKillSwitchIsOn && policy.phoneKillSwitchIsEditable)
        policy.choosePhoneKillSwitch(true)
        #expect(policy.phoneKillSwitchIsOn && policy.phoneKillSwitchIsEditable)
        #expect(!policy.effectiveIOS.excludeLocalNetworks, "The local network is blocked with it")
        policy.choosePhoneKillSwitch(false)
        #expect(!policy.phoneKillSwitchIsOn && !policy.killSwitch)
    }

    @Test func `turning the Kill switch off also clears the older explicit flag, so the switch never lies`() {
        var policy = ProtectionPolicy(ipv6Policy: .tunnel)
        policy.ios.includeAllNetworks = true
        #expect(policy.phoneKillSwitchIsOn, "The older flag makes the tunnel block, so the switch reads on")
        policy.choosePhoneKillSwitch(false)
        #expect(!policy.phoneKillSwitchIsOn && !policy.ios.includeAllNetworks && !policy.killSwitch)
    }

    @Test func `only always-on lockdown holds the Kill switch on`() {
        var policy = ProtectionPolicy(ipv6Policy: .tunnel)
        policy.alwaysOnLockdown = true
        #expect(policy.phoneKillSwitchIsOn && !policy.phoneKillSwitchIsEditable)
        policy.choosePhoneKillSwitch(false)
        #expect(policy.phoneKillSwitchIsOn, "The choice is ignored while lockdown holds it")
        policy.alwaysOnLockdown = false
        #expect(!policy.phoneKillSwitchIsOn && policy.phoneKillSwitchIsEditable)
    }

    @Test func `the warning beside the kill switch says the local network is blocked too`() {
        for platform in [ProtectionContext.Platform.mac, .iOS] {
            #expect(EditorProtectionCopy.killSwitchWarning(platform: platform) == ProtectionWarnings.killSwitchTurnedOn(platform: platform))
            #expect(EditorProtectionCopy.lockdownWarning(platform: platform)?.contains("unreachable") == true)
        }
        // On iPhone and iPad it also says what to do on hotel Wi-Fi, where the sign-in page cannot load.
        let phone = EditorProtectionCopy.killSwitchWarning(platform: .iOS)
        #expect(phone?.contains("Pause for Sign-In") == true && phone?.contains("hotel or airport Wi-Fi") == true)
    }

    @Test func `a kill switch that leaves the network's resolver reachable says so`() {
        var policy = ProtectionPolicy(ipv6Policy: .tunnel)
        #expect(EditorProtectionCopy.systemResolverNote(policy, dnsServers: []) == nil)
        policy.killSwitch = true
        #expect(EditorProtectionCopy.systemResolverNote(policy, dnsServers: []) == MacStrings.killSwitchSystemResolver)
        #expect(EditorProtectionCopy.systemResolverNote(policy, dnsServers: ["10.8.0.1"]) == nil)
        policy.dnsPolicy = .split(["corp.example"])
        #expect(EditorProtectionCopy.systemResolverNote(policy, dnsServers: ["10.8.0.1"]) == MacStrings.killSwitchSystemResolver)
    }

    @Test func `Apple TV has neither warning because it cannot enforce either option`() {
        #expect(EditorProtectionCopy.killSwitchWarning(platform: .tvOS) == nil)
        #expect(EditorProtectionCopy.lockdownWarning(platform: .tvOS) == nil)
    }

    @Test func `the option titles and the lockdown line are the owner's words`() {
        #expect(MacStrings.killSwitchOption == "Kill switch: block internet if the tunnel drops")
        #expect(MacStrings.alwaysOnLockdown == "Always-on lockdown")
        #expect(EditorProtectionCopy.lockdownSummary == "No traffic at all unless this tunnel is up, and it survives a restart.")
    }

    // MARK: Where the switches are

    private func source(_ path: String) throws -> String {
        try String(
            contentsOf: URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
                .appending(path: "Sources/WGEXUI/\(path)"),
            encoding: .utf8,
        )
    }

    @Test func `the shared editor and the Mac sheet both carry the two switches with their copy`() throws {
        let shared = try source("Editor/ProfileEditorForm+Protection.swift")
        for marker in [
            "MacStrings.killSwitchOption", "\"killSwitch\"", "EditorProtectionCopy.killSwitchWarning", "MacStrings.alwaysOnLockdown",
            "\"alwaysOnLockdown\"", "EditorProtectionCopy.lockdownSummary", "phoneKillSwitchIsEditable", "phoneKillSwitchIsOn",
        ] {
            #expect(shared.contains(marker), "\(marker)")
        }
        #expect(try source("Editor/ProfileEditorForm.swift").contains("editorSection(MacStrings.advanced) { lockdownRows }"))
        let mac = try source("Screens/Mac/MacTunnelProtectionSection.swift")
        for marker in [
            "MacStrings.killSwitchOption",
            "EditorProtectionCopy.killSwitchWarning",
            "EditorProtectionCopy.systemResolverNote",
            "MacTunnelLockdownRow",
            "\"alwaysOnLockdown\"",
        ] {
            #expect(mac.contains(marker), "\(marker)")
        }
        #expect(try source("Screens/Mac/MacTunnelEditSheet.swift").contains("MacTunnelLockdownRow(model: model)"))
    }
}
