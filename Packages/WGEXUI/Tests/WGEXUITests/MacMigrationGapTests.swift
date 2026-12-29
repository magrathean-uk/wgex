// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// What the audit of the agreed migration decisions found missing: the kill-switch choice for everyone, what a failed
    /// self-test tells the user, the watcher after a good migration, and the found-versus-imported tally.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacMigrationGapTests {
        private func official(_ name: String, _ state: NCConnectionState, onDemand: NCOnDemandState = .off) -> NCService {
            NCService(
                id: UUID().uuidString, name: name, kind: .vpn, isEnabled: true, state: state,
                appBundleID: OfficialWireGuardIdentity.macAppBundleID, onDemand: onDemand,
            )
        }

        private func other(_ name: String) -> NCService {
            NCService(id: UUID().uuidString, name: name, kind: .vpn, isEnabled: true, state: .connected, appBundleID: "com.example.vpn")
        }

        private func scan(official tunnels: [NCService] = [], others: [NCService] = []) -> MigrationScanResult {
            .scanned(OfficialWireGuardDetector.scan(NCList(services: tunnels + others, unrecognisedLineCount: 0)))
        }

        private func receiveActive(_ shell: MacShellModel, _ id: UUID, handshake: Bool) {
            var status = TunnelStatus.idle
            status.phase = .active(Generation(rawValue: 1)); status.protection = .protected; status.activeProfileID = id
            status.measuredAt = Date()
            shell.receive(status, at: Date().addingTimeInterval(-10))
            if handshake { status.health.lastHandshake = Date().addingTimeInterval(-1) }
            shell.receive(status, at: Date())
        }

        private func shell(with profile: TunnelProfile) -> MacShellModel {
            MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true), profiles: [profile],
            )
        }

        // MARK: 1. The kill-switch choice for everyone

        @Test func `the first tunnel added outside migration offers the switch once, off by default`() {
            let first = TunnelProfile(name: "Home"), second = TunnelProfile(name: "Work")
            let shell = shell(with: first)
            shell.tunnelAddedOutsideMigration(first.id)
            #expect(shell.migration.killSwitchOfferID == first.id)
            #expect(shell.migration.killSwitchOfferChoice == false)
            shell.finishKillSwitchOffer() // Done, switch left off
            #expect(shell.migration.killSwitchOfferID == nil)
            #expect(shell.preferences.migration.killSwitchPending.isEmpty && shell.preferences.migration.firstConnectIDs.isEmpty)
            shell.tunnelAddedOutsideMigration(second.id)
            #expect(shell.migration.killSwitchOfferID == nil, "asked once, never again")
        }

        @Test func `the offer is not made during a migration run, after migration made the choice, or if the tunnel already blocks`() {
            var blocking = TunnelProfile(name: "Blocking")
            blocking.protection.killSwitch = true
            let plain = TunnelProfile(name: "Plain")
            let shell = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: [blocking, plain],
            )
            shell.preferences.migration.setupStep = MacOnboardingStep.bringTunnels.storedName
            shell.tunnelAddedOutsideMigration(plain.id)
            #expect(shell.migration.killSwitchOfferID == nil, "migration setup asks on its own step")
            shell.preferences.migration.setupStep = nil
            shell.tunnelAddedOutsideMigration(blocking.id)
            #expect(shell.migration.killSwitchOfferID == nil)
            #expect(shell.preferences.migration.killSwitchOffered, "the editor's own choice counts as the answer")
            shell.preferences.migration.killSwitchOffered = false
            shell.setKillSwitchChoice(true)
            shell.migration.restore(ids: [plain.id], names: ["Plain"], killSwitch: true)
            shell.preferences.migration.setupStep = MacOnboardingStep.killSwitch.storedName
            shell.finishMigrationSetup()
            shell.tunnelAddedOutsideMigration(plain.id)
            #expect(shell.migration.killSwitchOfferID == nil, "finishing the migration answered the question")
        }

        @Test func `a yes waits for the tunnel's own handshake, then saves without a self-test or the old-setup suggestion`() async {
            let profile = TunnelProfile(name: "Home")
            let shell = shell(with: profile)
            let log = FailingSelfTest()
            shell.migration.selfTest = log
            shell.tunnelAddedOutsideMigration(profile.id)
            shell.migration.killSwitchOfferChoice = true
            shell.finishKillSwitchOffer()
            var applied: [UUID] = []
            let save: (UUID) async -> MigrationKillSwitchSave = { applied.append($0); return .saved }
            receiveActive(shell, profile.id, handshake: false)
            #expect(shell.migrationWork() == nil, "a connection with no handshake is not a successful one")
            #expect(applied.isEmpty)
            receiveActive(shell, profile.id, handshake: true)
            #expect(shell.migrationWork() == .firstConnect(profile.id))
            await shell.firstConnectReached(profile.id, applyKillSwitch: save)
            #expect(applied == [profile.id])
            #expect(await log.ran == 0, "there is no WireGuard setup to go back to, so no self-test")
            #expect(!shell.preferences.migration.suggestionPending)
            #expect(shell.preferences.migration.plainFirstConnectIDs.isEmpty && shell.preferences.migration.firstConnectIDs.isEmpty)
        }

        private actor FailingSelfTest: FirstConnectSelfTesting {
            private(set) var ran = 0
            func run(profileID _: UUID) async -> FirstConnectSelfTestOutcome { ran += 1; return .failed(reason: "unexpected") }
        }

        // MARK: 2. A failed self-test says what to do

        @Test func `a failed or interrupted test says WGEX is disconnected and gives the way back`() {
            for text in [MigrationCopy.selfTestFailed("no handshake"), MigrationCopy.selfTestInterrupted("no answer")] {
                #expect(text.contains("open WireGuard and turn your tunnel back on, and On-Demand too if you used it"))
                #expect(text.contains("removes its changes") || text.contains("removed its changes"))
            }
            #expect(MigrationCopy.selfTestFailed("x").contains("has disconnected"))
        }

        @Test func `the Open WireGuard button follows the app being installed and opening it is the only thing it does`() {
            let model = MacMigrationModel()
            #expect(model.wireGuardInstalled() == false, "nothing installed by default: no button")
            var opened = 0
            model.wireGuardInstalled = { true }
            model.openWireGuard = { opened += 1 }
            model.openWireGuard()
            #expect(opened == 1)
        }

        // MARK: 3. Watching after a good migration

        @Test func `another VPN is named, explained, dismissible and returns only when the state changes`() async {
            let model = MacMigrationModel()
            model.tunnelWanted = { true }
            model.scan = { scan(others: [other("Acme VPN")]) }
            await model.refreshWatch()
            let warning = model.returnWarning
            #expect(warning?.message.contains("Acme VPN") == true)
            #expect(warning?.message.contains("Two VPNs fight over routes") == true)
            #expect(warning?.menuTitle == MigrationCopy.menuOtherVPNTitle)
            model.dismissReturnWarning()
            await model.refreshWatch()
            #expect(model.returnWarning == nil, "same state, still dismissed")
            model.scan = { .unavailable }
            await model.refreshWatch()
            model.scan = { scan(others: [other("Acme VPN")]) }
            await model.refreshWatch()
            #expect(model.returnWarning == nil, "a look that failed is not a change of state")
            model.scan = { scan() }
            await model.refreshWatch()
            model.scan = { scan(others: [other("Acme VPN")]) }
            await model.refreshWatch()
            #expect(model.returnWarning != nil, "it went away and came back")
            model.dismissReturnWarning()
            model.scan = { scan(others: [other("Acme VPN"), other("Beta VPN")]) }
            await model.refreshWatch()
            #expect(model.returnWarning?.message.contains("Beta VPN") == true, "another VPN joining is a new state")
        }

        @Test func `official WireGuard and another VPN together are one warning that says both`() async {
            let model = MacMigrationModel()
            model.tunnelWanted = { true }
            model.scan = { scan(official: [official("home", .connected)], others: [other("Acme VPN")]) }
            await model.refreshWatch()
            let message = model.returnWarning?.message ?? ""
            #expect(message.contains("WireGuard turned a tunnel on again (home)") && message.contains("Acme VPN"))
        }

        @Test func `only a network change or a wake while the tunnel reasserts triggers a look`() {
            let id = UUID()
            let shell = shell(with: TunnelProfile(name: "Home"))
            func status(_ phase: TunnelPhase) {
                var status = TunnelStatus.idle
                status.phase = phase; status.activeProfileID = id; status.measuredAt = Date()
                shell.receive(status, at: Date())
            }
            let generation = Generation(rawValue: 3)
            status(.active(generation))
            #expect(shell.watchTrigger == nil)
            status(.reasserting(generation, reason: .pathChanged))
            #expect(shell.watchTrigger?.reason == .pathChanged)
            status(.reasserting(generation, reason: .wake))
            #expect(shell.watchTrigger?.reason == .wake)
            status(.reasserting(generation, reason: .endpointRotation))
            #expect(shell.watchTrigger == nil, "trying the next endpoint says nothing about other VPNs")
        }

        @Test func `a look at network change or wake is skipped while setup is open`() async {
            let shell = shell(with: TunnelProfile(name: "Home"))
            var looks = 0
            shell.migration.scan = { looks += 1; return .unavailable }
            await shell.networkOrWakeObserved()
            #expect(looks == 1)
            shell.showsOnboarding = true
            await shell.networkOrWakeObserved()
            #expect(looks == 1)
        }

        @Test func `the old-tunnel steps are numbered and cover both removing and going back`() {
            let text = MigrationCopy.removeOldSetup(keep: [])
            #expect(text.contains("1. ") && text.contains("2. "))
            #expect(text.contains(MigrationCopy.goBackTitle))
            #expect(text.contains("Manage Tunnels") && text.contains("turn your tunnel on"))
        }
    }

    private extension MacMigrationGapTests {
        @Test func `before it suggests deleting, WGEX names every WireGuard tunnel it does not have`() async {
            let profile = TunnelProfile(name: "home")
            let shell = shell(with: profile)
            shell.migration.wireGuardInstalled = { true }
            #expect(shell.tunnelsToKeepInWireGuard == nil, "no look yet: nothing is promised")
            #expect(MigrationCopy.removeOldSetup(keep: nil).contains(MigrationCopy.removeOldSetupNotCompared))
            shell.migration.scan = {
                scan(official: ["Home", "a", "b", "c", "d"].map { official($0, .disconnected) })
            }
            shell.preferences.migration.firstConnectIDs = [profile.id]
            receiveActive(shell, profile.id, handshake: true)
            await shell.firstConnectReached(profile.id) { _ in .saved }
            #expect(shell.showsOldSetupSuggestion)
            #expect(shell.tunnelsToKeepInWireGuard == ["a", "b", "c", "d"], "the look is made after the test")
            let text = MigrationCopy.removeOldSetup(keep: shell.tunnelsToKeepInWireGuard)
            #expect(text.contains("Keep these tunnels in WireGuard") && text.contains("a, b, c, d"), "none is hidden behind a count")
            #expect(text.contains("private key"))
        }

        // MARK: A Mac without WireGuard

        @Test func `without WireGuard the turn-off step, the way back to it and the clean-up advice are left out`() async {
            let id = UUID()
            let shell = MigrationTestScan.shell(path: [id])
            #expect(!shell.migration.wireGuardAbsent, "not looked yet is not absent")
            shell.migration.scan = { scan() }
            await shell.enteredOnboardingStep(.bringTunnels)
            #expect(shell.migration.wireGuardAbsent)
            #expect(shell.onboardingPath == [.welcome, .backgroundService, .bringTunnels, .killSwitch])
            await shell.advanceOnboarding()
            #expect(shell.onboardingStep == .killSwitch)
            shell.finishSetupLater()
            #expect(shell.resumeMigrationSetup() && shell.onboardingStep == .bringTunnels, "Continue there looks again")
            await shell.advanceOnboarding()
            shell.finishMigrationSetup()
            shell.migration.selfTest = FailingSelfTest()
            receiveActive(shell, id, handshake: true)
            await shell.firstConnectReached(id) { _ in .saved }
            #expect(shell.migration.selfTestFailure?.contains("Check that the server is running") == true)
            #expect(shell.migration.selfTestFailure?.contains("WireGuard") == false)
            shell.migration.selfTestFailure = nil
            shell.migration.selfTest = NoOpFirstConnectSelfTest()
            await shell.firstConnectReached(id) { _ in .saved }
            #expect(shell.preferences.migration.firstConnectIDs.isEmpty && !shell.showsOldSetupSuggestion)
        }

        @Test func `an installed app, one of its tunnels or a failed look keeps the turn-off step`() async {
            let looks: [(MigrationScanResult, Bool)] = [
                (scan(), true), (scan(official: [official("home", .disconnected)]), false), (.unavailable, false),
            ]
            for (result, installed) in looks {
                let shell = MigrationTestScan.shell(path: [UUID()])
                shell.migration.scan = { result }
                shell.migration.wireGuardInstalled = { installed }
                await shell.enteredOnboardingStep(.bringTunnels)
                await shell.advanceOnboarding()
                #expect(shell.onboardingStep == .turnOffWireGuard)
            }
        }

        // MARK: On-Demand in WireGuard

        @Test func `tunnels seen with On-Demand on are named again after setup until WGEX has a rule for them`() async {
            let home = TunnelProfile(name: "home")
            let shell = shell(with: home)
            shell.migration.wireGuardInstalled = { true }
            shell.beginMigrationRun()
            shell.recordMigrationImport(id: home.id, name: home.name)
            shell.migration.scan = { scan(official: [official("home", .disconnected, onDemand: .armed)]) }
            await shell.enteredOnboardingStep(.bringTunnels)
            shell.moveSetup(to: .turnOffWireGuard)
            // The person switches it off: the new look no longer shows it, the run still knows.
            shell.migration.scan = { scan(official: [official("home", .disconnected)]) }
            await shell.enteredOnboardingStep(.turnOffWireGuard)
            #expect(shell.preferences.migration.setupOnDemandNames == ["home"])
            shell.moveSetup(to: .killSwitch)
            shell.finishMigrationSetup()
            #expect(shell.preferences.migration.setupOnDemandNames.isEmpty)
            #expect(shell.onDemandReminders == [.init(name: "home", profileID: home.id)])
            #expect(MacMigrationNotices(model: shell).showsAny)
            shell.profiles[0].onDemand = .interfaces(.wifiOnly(.anySSID))
            #expect(shell.onDemandReminders.isEmpty, "set up in WGEX: nothing left to remind of")
            shell.profiles[0].onDemand = home.onDemand
            shell.dismissOnDemandReminder()
            #expect(shell.onDemandReminders.isEmpty)
        }

        @Test func `coming back to WGEX on a migration step looks at WireGuard again`() async {
            let shell = MigrationTestScan.shell(path: [UUID()])
            var looks = 0
            shell.migration.scan = { looks += 1; return scan(official: [official("home", .connected)]) }
            await shell.returnedToApp()
            #expect(looks == 0, "setup is not on screen and nothing is suggested")
            shell.showsOnboarding = true
            shell.moveSetup(to: .turnOffWireGuard)
            await shell.returnedToApp()
            #expect(looks == 1 && shell.migration.turnOffState == .tunnelActive(["home"]))
            shell.askToContinueAnyway()
            await shell.returnedToApp()
            #expect(looks == 1, "the question on screen is not disturbed")
            shell.confirmContinueAnyway()
            await shell.returnedToApp()
            #expect(looks == 1, "the protection step has nothing to look at")
        }

        // MARK: 4. Found versus imported

        @Test func `every official tunnel is listed whatever its state, and the tally names what was not imported`() throws {
            let result = scan(official: [
                official("home", .connected), official("office", .disconnected, onDemand: .armed),
                official("spare", .disconnected), official("old", .disconnected),
            ])
            guard case let .scanned(found) = result else { throw ReconciliationError.noScan }
            #expect(found.officialTunnels.count == 4, "a tunnel that is off and not armed is still found")
            let before = try #require(MigrationReconciliation(scan: found, importedNames: []))
            #expect(before.listing.contains("home (on)") && before.listing.contains("office (off, On-Demand on)"))
            #expect(before.listing.contains("spare (off)"))
            // The user imported Home (any case), and Office, which was renamed on import to avoid a clash.
            let after = try #require(MigrationReconciliation(scan: found, importedNames: ["Home", "office 2"]))
            #expect(after.summary == "4 found in WireGuard, 2 imported")
            #expect(after.notImportedNames == ["spare", "old"])
            #expect(after.notImportedLine == "Not imported: spare and old.")
            let everything = try #require(MigrationReconciliation(
                scan: found, importedNames: ["home", "office", "spare", "old"],
            ))
            #expect(everything.isComplete && everything.notImportedLine == nil)
        }

        @Test func `one imported name accounts for one found tunnel`() throws {
            let result = scan(official: [official("dup", .disconnected), official("dup", .disconnected)])
            guard case let .scanned(found) = result else { throw ReconciliationError.noScan }
            let one = try #require(MigrationReconciliation(scan: found, importedNames: ["dup"]))
            #expect(one.importedCount == 1 && one.notImportedNames == ["dup"])
        }

        /// "home 2" is a tunnel of its own in WireGuard as well as the name a second "home" would get.
        @Test func `a tunnel whose own name ends in a number is never taken for a renumbered one`() throws {
            let result = scan(official: [official("home", .disconnected), official("home 2", .disconnected)])
            guard case let .scanned(found) = result else { throw ReconciliationError.noScan }
            let one = try #require(MigrationReconciliation(scan: found, importedNames: ["home 2"]))
            #expect(one.notImportedNames == ["home"])
            let both = try #require(MigrationReconciliation(scan: found, importedNames: ["home 2", "home"]))
            #expect(both.isComplete)
            let renumbered = try #require(MigrationReconciliation(scan: found, importedNames: ["home 2", "home 3"]))
            #expect(renumbered.isComplete, "home was imported as home 3")
        }

        @Test(arguments: ["0", "1", "02", "\u{0662}"])
        func `an ending the importer never gives is another tunnel's own name`(ending: String) async throws {
            let other = "home \(ending)"
            let result = scan(official: [official("home", .disconnected)])
            guard case let .scanned(found) = result else { throw ReconciliationError.noScan }
            let renamed = try #require(MigrationReconciliation(scan: found, importedNames: [other]))
            #expect(renamed.notImportedNames == ["home"])
            #expect(!MigrationReconciliation.sameTunnel(imported: other, official: "home"))
            #expect(MigrationReconciliation.sameTunnel(imported: other, official: other), "an exact name still matches")
            #expect(MigrationReconciliation.sameTunnel(imported: "home 10", official: "home"))
            var profile = try EditorFixtures.profile()
            profile.name = other
            let shell = shell(with: profile)
            shell.migration.scan = { result }
            await shell.migration.refreshWatch()
            #expect(shell.tunnelsToKeepInWireGuard == ["home"])
        }

        @Test func `no reconciliation without a readable look or without official tunnels`() async {
            let model = MacMigrationModel()
            #expect(model.reconciliation == nil)
            model.scan = { .unavailable }
            await model.refreshWatch()
            #expect(model.reconciliation == nil)
            model.scan = { scan(others: [other("Acme VPN")]) }
            await model.refreshWatch()
            #expect(model.reconciliation == nil)
            model.scan = { scan(official: [official("home", .disconnected)]) }
            await model.refreshWatch()
            model.recordImported(id: UUID(), name: "home")
            #expect(model.reconciliation?.summary == "1 found in WireGuard, 1 imported")
        }

        private enum ReconciliationError: Error { case noScan }
    }
#endif
