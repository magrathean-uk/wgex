// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXDaemonProtocol

private struct AuthorisationTableTests {
    private static let owner: uid_t = 501
    private static let other: uid_t = 502
    private static let profile = UUID()

    private static func decide(
        _ request: Request,
        caller: uid_t = owner,
        console: Bool = true,
        admin: Bool = false,
        current: MacGlobalSettings? = .defaults,
        newer: Bool = false,
        app: Bool = false,
    ) -> AuthorisationDecision {
        AuthorisationTable.decide(
            request: request,
            callerUID: caller,
            isConsoleUser: console,
            hasAdminRight: admin,
            ownerUID: owner,
            currentSettings: current,
            clientIsNewer: newer,
            isAppClient: app,
        )
    }

    @Test(arguments: [uid_t(501), 502, 0])
    func `secure install status is readable but repair requires the admin right`(_ uid: uid_t) {
        #expect(Self.decide(.secureInstallStatus, caller: uid, console: false) == .allow)
        #expect(Self.decide(.performSecureInstall, caller: uid, console: false) == .deny(.adminRightRequired))
        #expect(Self.decide(.performSecureInstall, caller: uid, console: false, admin: true) == .allow)
    }

    /// Opening a sign-in window ends protection for its duration: only the app, for the owner at the console, may ask. The
    /// command line and root are refused; extending stays open to `wgex signin extend`.
    @Test
    func `only the app may open a sign-in window, for the owner at the console`() {
        let open = Request.openCaptiveWindow(seconds: 60)
        #expect(Self.decide(open, app: true) == .allow)
        #expect(Self.decide(open, app: false) == .deny(.notAppClient), "the command line cannot open a window")
        #expect(Self.decide(open, caller: 0, app: false) == .deny(.notOwner), "root has no exemption")
        #expect(Self.decide(open, caller: 0, app: true) == .deny(.notOwner))
        #expect(Self.decide(open, caller: Self.other, app: true) == .deny(.notOwner))
        #expect(Self.decide(open, console: false, app: true) == .deny(.notConsoleUser))
        let extend = Request.extendCaptiveWindow(seconds: 60)
        #expect(Self.decide(extend, app: false) == .allow)
    }

    @Test
    func `every request kind has a rule`() {
        #expect(Set(AuthorisationTable.rules.keys) == Set(RequestKind.allCases))
    }

    @Test
    func `owner-only requests refuse other users and root`() {
        for request in [
            Request.removeProfile(Self.profile, purgeSecrets: false),
            .stop(profileID: Self.profile, reason: .userRequested),
            .status,
        ] {
            #expect(Self.decide(request) == .allow)
            #expect(Self.decide(request, console: false) == .allow)
            #expect(Self.decide(request, caller: Self.other) == .deny(.notOwner))
            #expect(Self.decide(request, caller: 0) == .deny(.notOwner))
        }
    }

    /// M04-T38 (REV-M04-T37 Medium): the unregister lease is the app's or the console user's, and the owner's (the
    /// protection owner's). With no protection owner every peer is the owner, so a signed peer that is neither the app nor
    /// the console user can neither take nor renew it, and cannot keep another user's cutover starts refused.
    @Test
    func `the unregister lease is the app's or the console user's`() {
        func decide(_ caller: uid_t, owner: uid_t?, console: Bool, app: Bool) -> AuthorisationDecision {
            AuthorisationTable.decide(
                request: .quiesceForUnregister(seconds: 15), callerUID: caller, isConsoleUser: console, hasAdminRight: false,
                ownerUID: owner, isAppClient: app,
            )
        }
        for owner in [nil, Self.owner] as [uid_t?] {
            #expect(decide(Self.owner, owner: owner, console: true, app: false) == .allow)
            #expect(decide(Self.owner, owner: owner, console: false, app: true) == .allow)
            #expect(decide(Self.owner, owner: owner, console: false, app: false) == .deny(.notConsoleUser))
        }
        #expect(decide(Self.other, owner: nil, console: false, app: false) == .deny(.notConsoleUser))
        #expect(decide(0, owner: nil, console: false, app: false) == .deny(.notConsoleUser))
        #expect(decide(Self.other, owner: nil, console: true, app: false) == .allow)
        #expect(decide(Self.other, owner: Self.owner, console: true, app: true) == .deny(.notOwner))
        #expect(decide(0, owner: Self.owner, console: true, app: false) == .deny(.notOwner))
    }

    /// Running a shell command as root is the most dangerous thing a profile can ask for: granting consent needs the
    /// profile's owner and the admin right (root is not the owner), revoking it only the owner.
    @Test
    func `granting hook consent needs the owner and the admin right`() {
        let grant = Request.setHooksConsent(profileID: Self.profile, hash: String(repeating: "a", count: 64))
        #expect(Self.decide(grant) == .deny(.adminRightRequired))
        #expect(Self.decide(grant, admin: true) == .allow)
        #expect(Self.decide(grant, caller: Self.other, admin: true) == .deny(.notOwner))
        #expect(Self.decide(grant, caller: 0, admin: true) == .deny(.notOwner))
        let revoke = Request.setHooksConsent(profileID: Self.profile, hash: nil)
        #expect(Self.decide(revoke) == .allow)
        #expect(Self.decide(revoke, caller: Self.other) == .deny(.notOwner))
        #expect(Self.decide(.hooksConsent(profileID: Self.profile), caller: Self.other) == .deny(.notOwner))
    }

    @Test
    func `start needs owner and console user, or root`() {
        let start = Request.startIntent(profileID: Self.profile, transport: nil, hasSecrets: true)
        #expect(Self.decide(start) == .allow)
        #expect(Self.decide(start, console: false) == .deny(.notConsoleUser))
        #expect(Self.decide(start, caller: Self.other) == .deny(.notOwner))
        #expect(Self.decide(start, caller: 0, console: false) == .allow)
    }

    @Test
    func `tightening settings needs no admin right`() {
        var tighter = MacGlobalSettings.defaults
        tighter.lockdown = true
        tighter.allowLAN = false
        #expect(Self.decide(.setGlobalSettings(tighter)) == .allow)
        #expect(Self.decide(.setGlobalSettings(tighter), console: false) == .deny(.notConsoleUser))
    }

    @Test
    func `loosening settings needs the admin right`() {
        var locked = MacGlobalSettings.defaults
        locked.lockdown = true
        locked.allowLAN = false
        let unlock = MacGlobalSettings.defaults
        #expect(Self.decide(.setGlobalSettings(unlock), current: locked) == .deny(.adminRightRequired))
        #expect(Self.decide(.setGlobalSettings(unlock), admin: true, current: locked) == .allow)
        var longerWindow = MacGlobalSettings.defaults
        longerWindow.captiveWindowSeconds = 900
        #expect(Self.decide(.setGlobalSettings(longerWindow)) == .deny(.adminRightRequired))
        #expect(Self.decide(.setGlobalSettings(.defaults), current: nil) == .deny(.adminRightRequired))
    }

    @Test
    func `update and uninstall need the admin right`() {
        #expect(Self.decide(.uninstall(purgeState: true)) == .deny(.adminRightRequired))
        #expect(Self.decide(.uninstall(purgeState: true), admin: true) == .allow)
        #expect(Self.decide(.prepareForUpdate, admin: true) == .deny(.clientNotNewer))
        #expect(Self.decide(.prepareForUpdate, admin: true, newer: true) == .allow)
        #expect(Self.decide(.prepareForUpdate, newer: true) == .deny(.adminRightRequired))
    }

    @Test
    func `the admin right derives from the release base`() {
        #if DEBUG || WGEX_LAB_BUILD
            #expect(AuthorisationTable.adminRightName == "com.magrathean.WGEXApp.manage-protection.dev")
        #else
            #expect(AuthorisationTable.adminRightName == "com.magrathean.WGEXApp.manage-protection")
        #endif
    }
}
