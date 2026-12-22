// SPDX-License-Identifier: MIT

import Testing
@testable import WGEXUI

/// Owner decisions of 20 Dec 2026: the warnings shown where the kill switch is turned on and while the sign-in window is open.
private struct ProtectionWarningTests {
    @Test(arguments: [ProtectionContext.Platform.mac, .iOS])
    func `turning the kill switch on warns that local devices become unreachable`(platform: ProtectionContext.Platform) {
        let local = "Printers, NAS and other local devices will be unreachable while this tunnel is active."
        let warning = ProtectionWarnings.killSwitchTurnedOn(platform: platform)
        #expect(warning?.hasPrefix(local) == true)
        // Only iPhone and iPad add the hotel Wi-Fi sentence: they have Pause for Sign-In, the Mac has its sign-in window.
        #expect((warning?.contains("hotel or airport Wi-Fi") == true) == (platform == .iOS))
        #expect(ProtectionWarnings.alwaysOnLockdownTurnedOn(platform: platform)?.contains("unreachable") == true)
    }

    @Test
    func `Apple TV has no kill switch and so no warning`() {
        #expect(ProtectionWarnings.killSwitchTurnedOn(platform: .tvOS) == nil)
        #expect(ProtectionWarnings.alwaysOnLockdownTurnedOn(platform: .tvOS) == nil)
    }

    @Test
    func `the sign-in window warning says traffic is not protected`() {
        #expect(ProtectionWarnings.signInWindowOpen == "Your traffic is not protected until the window ends. Use it only to sign in.")
        // The countdown line keeps saying it is unprotected too.
        #expect(CaptiveWindowCopy.message(remaining: 120) == "Unprotected for 2:00 to sign in to this network")
    }
}
