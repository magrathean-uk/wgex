// SPDX-License-Identifier: MIT

import Testing
@testable import WGEXUI

/// Owner decisions of 20 Dec 2026: the warnings shown where the kill switch is turned on and while the sign-in window is open.
private struct ProtectionWarningTests {
    @Test(arguments: [ProtectionContext.Platform.mac, .iOS])
    func `turning the kill switch on warns that local devices become unreachable`(platform: ProtectionContext.Platform) {
        #expect(ProtectionWarnings.killSwitchTurnedOn(platform: platform)
            == "Printers, NAS and other local devices will be unreachable while this tunnel is active.")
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
