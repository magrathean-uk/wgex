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

/// The authorisation table written out by hand, so that a rule loosened in the product fails here. Nothing below is computed
/// from the product's table.
private struct AuthorisationDecisionTests {
    private static let yes = AuthorisationDecision.allow
    private static let notOwner = AuthorisationDecision.deny(.notOwner)
    private static let notConsole = AuthorisationDecision.deny(.notConsoleUser)
    private static let needsAdmin = AuthorisationDecision.deny(.adminRightRequired)
    private static let notApp = AuthorisationDecision.deny(.notAppClient)
    private static let id = UUID()

    /// The decisions for the owner (501), another user (502) and root, each in the order of `circumstances`.
    private struct Row {
        let request: Request
        let app: Bool
        let owner: [AuthorisationDecision]
        let other: [AuthorisationDecision]
        let root: [AuthorisationDecision]

        init(
            _ request: Request, app: Bool = false,
            owner: [AuthorisationDecision], other: [AuthorisationDecision], root: [AuthorisationDecision],
        ) {
            self.request = request; self.app = app
            self.owner = owner; self.other = other; self.root = root
        }

        /// The owner at the console, and root anywhere.
        static func ownerAtConsole(_ request: Request) -> Row {
            Row(
                request,
                owner: [notConsole, notConsole, yes, yes],
                other: [notOwner, notOwner, notOwner, notOwner],
                root: [yes, yes, yes, yes],
            )
        }

        /// The owner in every circumstance, and nobody else in any.
        static func ownerOnly(_ request: Request) -> Row {
            Row(
                request,
                owner: [yes, yes, yes, yes],
                other: [notOwner, notOwner, notOwner, notOwner],
                root: [notOwner, notOwner, notOwner, notOwner],
            )
        }
    }

    private static let circumstances: [(console: Bool, admin: Bool)] = [(false, false), (false, true), (true, false), (true, true)]

    /// Any client may ask, or the admin right decides, whoever the caller is.
    private static func globalRows() -> [Row] {
        [
            Row(
                .hello(clientVersion: "1", clientBuild: 11),
                owner: [yes, yes, yes, yes],
                other: [yes, yes, yes, yes],
                root: [yes, yes, yes, yes],
            ),
            Row(
                .secureInstallStatus,
                owner: [yes, yes, yes, yes],
                other: [yes, yes, yes, yes],
                root: [yes, yes, yes, yes],
            ),
            Row(
                .performSecureInstall,
                owner: [needsAdmin, yes, needsAdmin, yes],
                other: [needsAdmin, yes, needsAdmin, yes],
                root: [needsAdmin, yes, needsAdmin, yes],
            ),
            Row(
                .prepareForUpdate,
                owner: [needsAdmin, yes, needsAdmin, yes],
                other: [needsAdmin, yes, needsAdmin, yes],
                root: [needsAdmin, yes, needsAdmin, yes],
            ),
            Row(
                .uninstall(purgeState: false),
                owner: [needsAdmin, yes, needsAdmin, yes],
                other: [needsAdmin, yes, needsAdmin, yes],
                root: [needsAdmin, yes, needsAdmin, yes],
            ),
        ]
    }

    /// The owner alone, at the console or not; root is not the owner.
    private static func ownerRows() -> [Row] {
        [
            .ownerOnly(.installProfile(.init(profile: TunnelProfile(id: id, name: "Fixture"), revision: 1))),
            .ownerOnly(.removeProfile(id, purgeSecrets: false)),
            .ownerOnly(.status),
            .ownerOnly(.statistics),
            .ownerOnly(.logs(since: nil, limit: 10)),
            .ownerOnly(.diagnostics(.init(includeLogs: true, since: nil, profileIDs: [id]))),
            .ownerOnly(.subscribeEvents(includeLogs: true)),
            .ownerOnly(.stop(profileID: id, reason: .userRequested)),
            .ownerOnly(.stopCurrent(reason: .userRequested)),
            .ownerOnly(.abortCutover),
            .ownerOnly(.disarmOnDemand(profileID: id)),
            .ownerOnly(.hooksConsent(profileID: id)),
            .ownerOnly(.setHooksConsent(profileID: id, hash: nil)),
            Row(
                .setHooksConsent(profileID: id, hash: String(repeating: "a", count: 64)),
                owner: [needsAdmin, yes, needsAdmin, yes],
                other: [notOwner, notOwner, notOwner, notOwner],
                root: [notOwner, notOwner, notOwner, notOwner],
            ),
        ]
    }

    /// The owner at the console, or root. Closing the sign-in window tightens, so anyone at the console may.
    private static func consoleRows() -> [Row] {
        [
            .ownerAtConsole(.startIntent(profileID: id, transport: nil, hasSecrets: false)),
            .ownerAtConsole(.startCutover(profileID: id, confirmWithin: 600, hasSecrets: false)),
            .ownerAtConsole(.confirmCutover),
            .ownerAtConsole(.selectTransport(profileID: id, transport: nil)),
            .ownerAtConsole(.extendCaptiveWindow(seconds: 60)),
            .ownerAtConsole(.setStartBeforeLoginIntent(profileID: id, enabled: false)),
            .ownerAtConsole(.armOnDemand(profileID: id, hasSecrets: false)),
            .ownerAtConsole(.runSelfTest(deadlineSeconds: 120)),
            Row(
                .closeCaptiveWindow,
                owner: [notConsole, notConsole, yes, yes],
                other: [notConsole, notConsole, yes, yes],
                root: [yes, yes, yes, yes],
            ),
        ]
    }

    /// Only the app opens a sign-in window; root has no exemption.
    private static func signInRows() -> [Row] {
        [
            Row(
                .openCaptiveWindow(seconds: 60),
                owner: [notApp, notApp, notApp, notApp],
                other: [notOwner, notOwner, notOwner, notOwner],
                root: [notOwner, notOwner, notOwner, notOwner],
            ),
            Row(
                .openCaptiveWindow(seconds: 60),
                app: true,
                owner: [notConsole, notConsole, yes, yes],
                other: [notOwner, notOwner, notOwner, notOwner],
                root: [notOwner, notOwner, notOwner, notOwner],
            ),
        ]
    }

    /// Rows that also depend on what is asked or on which client asks.
    private static func conditionalRows() -> [Row] {
        var tighter = MacGlobalSettings.defaults, looser = MacGlobalSettings.defaults
        tighter.lockdown = true
        looser.captiveWindowSeconds += 1
        let wifi = WiFiObservation(interfaceName: "en0", reading: .notAssociated, observedAtContinuous: 1)
        return [
            Row(
                .setGlobalSettings(tighter),
                owner: [notConsole, notConsole, yes, yes],
                other: [notOwner, notOwner, notOwner, notOwner],
                root: [notOwner, notOwner, notOwner, notOwner],
            ),
            Row(
                .setGlobalSettings(looser),
                owner: [needsAdmin, yes, needsAdmin, yes],
                other: [needsAdmin, yes, needsAdmin, yes],
                root: [needsAdmin, yes, needsAdmin, yes],
            ),
            Row(
                .reportWiFiNetwork(wifi),
                owner: [notApp, notApp, notApp, notApp],
                other: [notApp, notApp, notApp, notApp],
                root: [notApp, notApp, notApp, notApp],
            ),
            Row(
                .reportWiFiNetwork(wifi),
                app: true,
                owner: [notConsole, notConsole, yes, yes],
                other: [notConsole, notConsole, yes, yes],
                root: [notConsole, notConsole, yes, yes],
            ),
            Row(
                .quiesceForUnregister(seconds: 15),
                owner: [notConsole, notConsole, yes, yes],
                other: [notOwner, notOwner, notOwner, notOwner],
                root: [notOwner, notOwner, notOwner, notOwner],
            ),
            Row(
                .quiesceForUnregister(seconds: 15),
                app: true,
                owner: [yes, yes, yes, yes],
                other: [notOwner, notOwner, notOwner, notOwner],
                root: [notOwner, notOwner, notOwner, notOwner],
            ),
        ]
    }

    @Test
    func `every request kind is decided as written here`() {
        let rows = Self.globalRows() + Self.ownerRows() + Self.consoleRows() + Self.signInRows() + Self.conditionalRows()
        #expect(Set(rows.map(\.request.kind)) == Set(RequestKind.allCases))
        for row in rows {
            for (caller, expected) in [(uid_t(501), row.owner), (502, row.other), (0, row.root)] {
                #expect(expected.count == Self.circumstances.count)
                for (circumstance, decision) in zip(Self.circumstances, expected) {
                    let decided = AuthorisationTable.decide(
                        request: row.request, callerUID: caller, isConsoleUser: circumstance.console,
                        hasAdminRight: circumstance.admin, ownerUID: 501, currentSettings: .defaults, clientIsNewer: true,
                        isAppClient: row.app,
                    )
                    #expect(
                        decided == decision,
                        "\(row.request.kind), uid \(caller), console \(circumstance.console), admin \(circumstance.admin), app \(row.app)",
                    )
                }
            }
        }
    }
}
