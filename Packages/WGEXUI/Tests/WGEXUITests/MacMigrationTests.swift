// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// Synthetic scan results for the migration tests.
    package enum MigrationTestScan {
        package static func scan(_ verdict: OfficialWireGuardVerdict, active: [String] = [], armed: [String] = []) -> MigrationScanResult {
            func service(_ name: String, _ state: NCConnectionState) -> NCService {
                NCService(
                    id: UUID().uuidString, name: name, kind: .vpn, isEnabled: true, state: state,
                    appBundleID: OfficialWireGuardIdentity.macAppBundleID, onDemand: .off,
                )
            }
            return .scanned(MigrationVPNScan(
                verdict: verdict, activeOfficial: active.map { service($0, .connected) },
                armedOfficial: armed.map { service($0, .disconnected) }, unverifiedOfficial: [], otherActiveVPNs: [],
            ))
        }

        /// Setup open on the import step; the imported tunnels exist in WGEX, as they do after an import.
        @MainActor package static func shell(path imported: [UUID] = []) -> MacShellModel {
            let shell = MacShellModel(dependencies: .init(
                backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true,
                operations: MacShellOperations(deleteProfile: { _ in }),
            ))
            shell.profiles = imported.map { TunnelProfile(id: $0, name: "t\($0.uuidString.prefix(4))") }
            // A run is open on the first migration step, as when setup leaves the service step.
            shell.preferences.migration.setupStep = MacOnboardingStep.bringTunnels.storedName
            shell.revisit(.bringTunnels)
            for id in imported {
                shell.recordMigrationImport(id: id, name: "t\(id.uuidString.prefix(4))")
            }
            return shell
        }
    }

    @MainActor @Suite(.timeLimit(.minutes(2)))
    private struct MacMigrationTests {
        // MARK: Turn off WireGuard

        private func model(returning result: MigrationScanResult) -> MacMigrationModel {
            let model = MacMigrationModel()
            model.scan = { result }
            return model
        }

        @Test func `Continue is on only when clear, or when unverified and the user confirmed`() async {
            let cases: [(MigrationScanResult, Bool, Bool)] = [
                (MigrationTestScan.scan(.clear), false, true),
                (MigrationTestScan.scan(.unverified), false, false),
                (MigrationTestScan.scan(.unverified), true, true),
                (.unavailable, false, false),
                (.unavailable, true, true),
                (MigrationTestScan.scan(.tunnelActive, active: ["home"]), true, false),
                (MigrationTestScan.scan(.onDemandArmed, armed: ["home"]), true, false),
            ]
            for (result, confirmed, expected) in cases {
                let model = model(returning: result)
                #expect(!model.canContinueFromTurnOff)
                await model.checkWireGuard()
                model.confirmedOff = confirmed && (model.turnOffState == .unverified)
                #expect(model.canContinueFromTurnOff == expected, "\(result) confirmed \(confirmed)")
            }
        }

        @Test func `the step names the tunnels that are on and the ones that would return`() async {
            let active = model(returning: MigrationTestScan.scan(.tunnelActive, active: ["a", "b", "c", "d"]))
            await active.checkWireGuard()
            #expect(active.turnOffState == .tunnelActive(["a", "b", "c", "d"]))
            #expect(MigrationCopy.tunnelActive(MigrationNames.list(["a", "b", "c", "d"]))
                == "WireGuard still has a tunnel on: a, b, c and 1 more. Disconnect it in the WireGuard app, then choose Check Again.")
            #expect(MigrationNames.list(["home", "office"]) == "home and office")
            #expect(MigrationNames.list(["only"]) == "only")
            let armed = model(returning: MigrationTestScan.scan(.onDemandArmed, armed: ["home"]))
            await armed.checkWireGuard()
            #expect(armed.turnOffState == .onDemandArmed(["home"]))
            #expect(MigrationCopy.onDemandArmed("home").contains("Turn On-Demand off in the WireGuard app"))
        }

        @Test func `Check Again looks again and a changed answer drops the old confirmation`() async {
            let model = MacMigrationModel()
            var answers: [MigrationScanResult] = [MigrationTestScan.scan(.unverified), MigrationTestScan.scan(.clear)]
            model.scan = { answers.removeFirst() }
            await model.checkWireGuard()
            model.confirmedOff = true
            #expect(model.canContinueFromTurnOff)
            await model.checkWireGuard()
            #expect(model.turnOffState == .clear)
            #expect(!model.confirmedOff)
            #expect(model.canContinueFromTurnOff)
        }

        @Test func `every arrival on the step looks again, and the button looks again`() async {
            let shell = MacShellModel(dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true))
            var looks = 0
            shell.migration.scan = { looks += 1; return .scanned(MigrationVPNScan(
                verdict: .clear, activeOfficial: [], armedOfficial: [], unverifiedOfficial: [], otherActiveVPNs: [],
            )) }
            await shell.enteredOnboardingStep(.killSwitch)
            #expect(looks == 0)
            await shell.enteredOnboardingStep(.bringTunnels) // one look, to list what WireGuard has
            #expect(looks == 1)
            await shell.enteredOnboardingStep(.turnOffWireGuard)
            #expect(looks == 2)
            await shell.enteredOnboardingStep(.turnOffWireGuard)
            #expect(looks == 3, "an earlier result is never reused")
        }

        // MARK: Step order

        @Test func `the import step needs an imported tunnel to continue and can be skipped`() async {
            let empty = MigrationTestScan.shell()
            #expect(!empty.canAdvance)
            await empty.advanceOnboarding()
            #expect(empty.onboardingStep == .bringTunnels)
            empty.skipBringingTunnels()
            #expect(empty.onboardingStep == .addTunnel)
            let full = MigrationTestScan.shell(path: [UUID()])
            #expect(full.canAdvance)
            await full.advanceOnboarding()
            #expect(full.onboardingStep == .turnOffWireGuard)
        }

        @Test func `WireGuard must be off before the kill switch step, then the choice is stored and setup ends`() async {
            let id = UUID()
            let shell = MigrationTestScan.shell(path: [id])
            shell.migration.scan = { .unavailable }
            await shell.advanceOnboarding()
            #expect(shell.onboardingStep == .turnOffWireGuard)
            await shell.migration.checkWireGuard()
            #expect(!shell.canAdvance)
            shell.migration.confirmedOff = true
            #expect(shell.canAdvance)
            await shell.advanceOnboarding()
            #expect(shell.onboardingStep == .killSwitch)
            #expect(!shell.migration.killSwitchChoice)
            shell.finishMigrationSetup()
            #expect(shell.preferences.migration.firstConnectIDs == [id])
            #expect(shell.preferences.migration.killSwitchPending.isEmpty)
            #expect(!shell.migrationRunActive)
            shell.setKillSwitchChoice(true)
            shell.finishMigrationSetup()
            #expect(shell.preferences.migration.firstConnectIDs == [id])
            #expect(shell.preferences.migration.killSwitchPending == [id])
        }

        @Test func `the kill switch copy is the one switch with the local network warning`() {
            #expect(MigrationCopy.killSwitchToggle == "Block internet if the tunnel drops")
            #expect(ProtectionWarnings.killSwitchTurnedOn(platform: .mac) == MacStrings.killSwitchLocalNetworkWarning)
            #expect(MigrationCopy.bringExportHint.contains("Manage Tunnels"))
            #expect(MigrationCopy.bringExportHint.contains("Export Tunnels to Zip"))
        }
    }
#endif
