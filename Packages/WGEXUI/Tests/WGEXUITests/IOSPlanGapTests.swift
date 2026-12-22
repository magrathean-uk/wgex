// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXUI

/// Gaps against the product plan on iPhone and iPad: the hint that must not mistake WGEX's own tunnel for another VPN, the
/// exclusions that say what this platform does, and Pause for Sign-In's rules.
private struct IOSPlanGapTests {
    // MARK: A VPN may be on

    @Test func `the other-VPN hint is never shown because of WGEX's own tunnel`() {
        #expect(IOSVPNHint.shows(seemsOn: true, wgexTunnelOn: false))
        #expect(!IOSVPNHint.shows(seemsOn: true, wgexTunnelOn: true), "WGEX's tunnel looks like any other VPN interface")
        #expect(!IOSVPNHint.shows(seemsOn: false, wgexTunnelOn: false))
    }

    // MARK: Exclusions

    private func editor() throws -> ProfileEditorModel {
        let parsed = try EditorFixtures.parsed("single-peer-full-tunnel")
        var profile = parsed.profile
        profile.protection.ipv6Policy = .allowOutside
        return try ProfileEditorModel(profile: profile, secrets: parsed.secrets, allowsIncomplete: true)
    }

    @Test func `iPhone and iPad refuse a port exclusion in place and take addresses and names`() throws {
        let model = try editor()
        for text in ["443", "6881-6889/udp", "1911/tcp"] {
            #expect(model.exclusionValidation(text, platform: .iOS) == .invalid("Ports cannot be excluded on this device."), "\(text)")
            #expect(!model.addExclusion(text, platform: .iOS), "\(text)")
        }
        #expect(model.draft.exclusions.isEmpty)
        #expect(model.addExclusion("203.0.113.0/24", platform: .iOS))
        #expect(model.addExclusion("example.com", platform: .iOS))
        // The Mac applies ports with its packet filter, so the same entry is a valid one there.
        #expect(model.exclusionValidation("1911/tcp", platform: .mac) == .valid)
    }

    // MARK: Pause for Sign-In

    private func profile(killSwitch: Bool = true, lockdown: Bool = false) -> TunnelProfile {
        var profile = TunnelProfile(name: "Hotel")
        profile.protection.killSwitch = killSwitch
        profile.protection.alwaysOnLockdown = lockdown
        return profile
    }

    @Test func `the window's copy has the kill switch out of force and nothing else changed`() {
        var saved = profile()
        saved.onDemand = .always(exceptSSIDs: [])
        #expect(saved.protection.effectiveIOS.includeAllNetworks)
        let paused = IOSSignInPause.paused(saved)
        #expect(!paused.protection.effectiveIOS.includeAllNetworks && !paused.protection.killSwitchInForce)
        #expect(paused.onDemand == saved.onDemand, "Arming is never part of a pause")
        var restored = paused
        restored.protection = saved.protection
        #expect(restored == saved, "Only the protection flags differ, and the saved profile is a value that was not touched")
        // Lockdown is not the pause's to change: its connect-on-any-network rule stays in the compiled configuration.
        let locked = profile(killSwitch: false, lockdown: true)
        #expect(IOSSignInPause.paused(locked).protection.alwaysOnLockdown)
    }

    @Test func `no pause is offered while lockdown is on, and one line says why`() {
        let locked = profile(killSwitch: false, lockdown: true)
        #expect(!IOSSignInPause.isOffered(for: locked, tunnelOn: true, pause: nil))
        #expect(!IOSSignInPause.isOffered(for: profile(killSwitch: true, lockdown: true), tunnelOn: true, pause: nil))
        #expect(IOSSignInPause.lockdownRefusal(for: locked, tunnelOn: true, pause: nil) == PlatformStrings.signInPauseLockdown)
        #expect(PlatformStrings.signInPauseLockdown
            == "No sign-in pause while always-on lockdown is on. Turn lockdown off to sign in to this network, then turn it back on.")
        #expect(IOSSignInPause.lockdownRefusal(for: locked, tunnelOn: false, pause: nil) == nil)
        #expect(IOSSignInPause.lockdownRefusal(for: profile(), tunnelOn: true, pause: nil) == nil)
    }

    @Test func `while a pause is open the Protection page disables the switch, names the saved value and hides the blocking note`() {
        let pause = IOSSignInPause(profileID: UUID(), from: Date(timeIntervalSince1970: 1_800_000_000))
        let now = pause.endsAt.addingTimeInterval(-83)
        let paused = IOSKillSwitchPausePresentation(pause: pause, profileID: pause.profileID)
        #expect(paused.switchDisabled && !paused.showsKillSwitchNote)
        #expect(paused.caption(savedOn: true, at: now) == "Saved: on. Paused for sign-in, 1:23 left")
        let other = IOSKillSwitchPausePresentation(pause: pause, profileID: UUID())
        #expect(!other.switchDisabled && other.showsKillSwitchNote && other.caption(savedOn: true, at: now) == nil)
    }

    @Test func `the pause is offered only while the kill switch is in force on a tunnel that is on, one window at a time`() {
        let saved = profile()
        let open = IOSSignInPause(profileID: saved.id, from: Date())
        #expect(IOSSignInPause.isOffered(for: saved, tunnelOn: true, pause: nil))
        #expect(!IOSSignInPause.isOffered(for: saved, tunnelOn: false, pause: nil), "A tunnel that is off blocks nothing")
        #expect(!IOSSignInPause.isOffered(for: profile(killSwitch: false), tunnelOn: true, pause: nil))
        #expect(!IOSSignInPause.isOffered(for: saved, tunnelOn: true, pause: open))
    }

    @Test func `the window lasts two minutes, counts down and never reads below zero`() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let pause = IOSSignInPause(profileID: UUID(), from: start)
        #expect(IOSSignInPause.length == 120)
        #expect(pause.countdown(at: start) == "2:00")
        #expect(pause.countdown(at: start.addingTimeInterval(61.2)) == "0:59")
        #expect(!pause.hasEnded(at: start.addingTimeInterval(119.9)))
        #expect(pause.hasEnded(at: start.addingTimeInterval(120)))
        #expect(pause.remaining(at: start.addingTimeInterval(500)) == 0)
    }

    @Test func `the warning is the Mac's sentence and states the limit of a suspended app`() {
        #expect(PlatformStrings.signInPauseWarning.hasPrefix(ProtectionWarnings.signInWindowOpen))
        #expect(PlatformStrings.signInPauseWarning.contains("The kill switch stays off until WGEX is opened again"))
    }

    @Test func `while a pause is open the tunnel page says the kill switch is paused, never on`() throws {
        var profile = try EditorFixtures.parsed("single-peer-full-tunnel").profile
        profile.protection.killSwitch = true
        let pause = IOSSignInPause(profileID: profile.id, from: Date())
        func value(_ open: IOSSignInPause?, pending: Bool = false) -> String? {
            IOSTunnelPagePresentation(
                profile: profile, status: .idle, activeProfileID: nil, userInitiated: true, statistics: nil,
                protection: profile.protection, device: .iPhone, restartPending: pending, signInPause: open,
            ).groups.flatMap(\.rows).first { $0.id == "killSwitch" }?.value
        }
        #expect(value(pause) == PlatformStrings.killSwitchPaused)
        #expect(value(pause, pending: true) == PlatformStrings.killSwitchPaused, "A pending mark never turns a paused row into on")
        #expect(value(nil) == MacStrings.killSwitchOn)
        func local(_ open: IOSSignInPause?) -> String? {
            IOSTunnelPagePresentation(
                profile: profile, status: .idle, activeProfileID: nil, userInitiated: true, statistics: nil,
                protection: profile.protection, device: .iPhone, signInPause: open,
            ).groups.flatMap(\.rows).first { $0.id == "localNetwork" }?.value
        }
        #expect(local(pause) == PlatformStrings.killSwitchPaused, "The local network may be open in the paused session")
        #expect(local(nil) == MacStrings.localNetworkNotAllowed)
        // A window open on another tunnel changes nothing here.
        #expect(value(IOSSignInPause(profileID: UUID(), from: Date())) == MacStrings.killSwitchOn)
    }
}
