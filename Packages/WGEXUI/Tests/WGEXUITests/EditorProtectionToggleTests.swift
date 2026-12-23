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

    @Test func `Force all traffic shows on and is disabled while the kill switch forces it`() {
        var policy = ProtectionPolicy(ipv6Policy: .tunnel)
        #expect(!policy.forceAllTrafficSwitchIsOn)
        #expect(policy.forceAllTrafficSwitchIsEditable)
        policy.chooseKillSwitch(true)
        #expect(policy.forceAllTrafficSwitchIsOn)
        #expect(!policy.forceAllTrafficSwitchIsEditable)
        #expect(!policy.effectiveIOS.excludeLocalNetworks, "The local network is blocked with it")
        policy.chooseKillSwitch(false)
        policy.alwaysOnLockdown = true
        #expect(policy.forceAllTrafficSwitchIsOn && !policy.forceAllTrafficSwitchIsEditable)
        policy.alwaysOnLockdown = false
        #expect(!policy.forceAllTrafficSwitchIsOn && policy.forceAllTrafficSwitchIsEditable)
    }

    @Test func `the stored Force all traffic choice is kept when the kill switch goes off`() {
        var policy = ProtectionPolicy(ipv6Policy: .tunnel)
        policy.ios.includeAllNetworks = true
        policy.chooseKillSwitch(true)
        policy.chooseKillSwitch(false)
        #expect(policy.forceAllTrafficSwitchIsOn && policy.forceAllTrafficSwitchIsEditable)
    }

    @Test(arguments: [ProtectionContext.Platform.mac, .iOS])
    func `the warning beside the kill switch says the local network is blocked too`(_ platform: ProtectionContext.Platform) {
        let warning = EditorProtectionCopy.killSwitchWarning(platform: platform)
        #expect(warning == ProtectionWarnings.killSwitchTurnedOn(platform: platform))
        #expect(warning == "Printers, NAS and other local devices will be unreachable while this tunnel is active.")
        #expect(EditorProtectionCopy.lockdownWarning(platform: platform)?.contains("unreachable") == true)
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
            "\"alwaysOnLockdown\"", "EditorProtectionCopy.lockdownSummary", "forceAllTrafficSwitchIsEditable", "forceAllTrafficSwitchIsOn",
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
