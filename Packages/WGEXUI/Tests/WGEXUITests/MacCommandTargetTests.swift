// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import Foundation
    import SwiftUI
    import Testing
    import WGEXCore
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    import WGEXTesting
    @testable import WGEXUI

    /// Mac commands name their tunnel and what they do (#35), and the menu keeps one owner of measurements (#34).
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacCommandTargetTests {
        private static let rule = OnDemandPolicy.interfaces(.wifiOrEthernet(.exceptSSIDs(["Home"])))
        private let date = Date(timeIntervalSince1970: 1_800_000_000)

        private final class Log: @unchecked Sendable {
            var arms: [UUID] = []
            var disarms: [UUID] = []
            var stops = 0
        }

        private enum Situation { case armedUp, upNotArmed, armedIdle, ruleIdle, preparing }

        private struct Rig {
            let model: MacShellModel
            let log: Log
            let a: TunnelProfile
            let b: TunnelProfile
        }

        private func complete(_ name: String, rule: Bool = false) throws -> TunnelProfile {
            var profile = TunnelProfile(name: name)
            profile.interface.addresses = try [IPAddressRange("10.8.0.2/24")]
            profile.peers = try [.init(
                publicKey: profile.interface.publicKey, allowedIPs: [.allIPv4], endpoint: Endpoint("saved.example:51820"),
            )]
            if rule { profile.onDemand = Self.rule }
            return profile
        }

        /// A real-mode shell (on-demand needs the daemon) viewing B while A is the tunnel the daemon reports.
        private func rig(_ situation: Situation, aHasRule: Bool = true) throws -> Rig {
            let a = try complete("Alpha", rule: aHasRule)
            let b = try complete("Bravo")
            let log = Log()
            let model = MacShellModel(
                dependencies: .init(
                    backend: FakeTunnelBackend(), service: FakeServiceController(initial: .enabled), simulated: false,
                    operations: MacShellOperations(
                        armOnDemand: { log.arms.append($0.id) },
                        disarmOnDemand: { log.disarms.append($0) },
                    ),
                ),
                profiles: [a, b],
            )
            model.daemonHooks.continuousNow = { XPCClock.continuousSeconds }
            model.daemonHooks.stopCurrent = { log.stops += 1 }
            model.receiveConnection(.connected(daemonBuild: 10))
            model.selectedProfileID = b.id
            var status = TunnelStatus.idle
            status.measuredAt = Date()
            status.measuredAtContinuous = XPCClock.continuousSeconds
            if situation == .armedUp || situation == .upNotArmed || situation == .preparing {
                status.phase = situation == .preparing ? .preparing(Generation(rawValue: 1)) : .active(Generation(rawValue: 1))
                status.protection = situation == .preparing ? .unprotected : .protected
                status.activeProfileID = a.id
            }
            if situation == .armedUp || situation == .armedIdle || situation == .preparing {
                status.onDemand = OnDemandStatus(
                    armedProfileID: a.id, activated: false, network: .wifi, ssid: .known, decision: .connect,
                )
            }
            if situation == .armedIdle || situation == .ruleIdle {
                model.selectedProfileID = a.id
            }
            model.receive(status, at: Date())
            return Rig(model: model, log: log, a: a, b: b)
        }

        // MARK: #35 the command names the tunnel and the effect

        @Test func `viewing B with A running the Tunnel command names A`() throws {
            let rig = try rig(.upNotArmed)
            let command = rig.model.tunnelMenuCommand
            #expect(rig.model.selectedProfileID == rig.b.id)
            #expect(command.target == rig.a.id)
            #expect(command.title == "Disconnect \u{201C}Alpha\u{201D}")
            #expect(command.help?.contains("on-demand setting does not change") == true)
            #expect(command.enabled)
        }

        @Test func `an armed running tunnel says it disables on-demand and deactivates, on every surface, with one effect`() async throws {
            let rig = try rig(.armedUp)
            let alpha = rig.a
            #expect(rig.model.tunnelMenuCommand.title == "Disable on-demand and deactivate \u{201C}Alpha\u{201D}")
            #expect(rig.model.tunnelEffect(alpha) == .disableOnDemandAndDeactivate)
            #expect(rig.model.tunnelEffectHelp(alpha).contains("stops on-demand from activating it again"))
            let page = MacTunnelPagePresentation(model: rig.model, profile: alpha).status
            #expect(page.buttonTitle == MacStrings.disableOnDemandAndDeactivate)
            // Menu row, page button and shortcut all disarm the same tunnel.
            await rig.model.toggleMenuTunnel(alpha.id)
            #expect(rig.log.disarms == [alpha.id])
            await rig.model.toggleActiveConnection()
            #expect(rig.log.disarms == [alpha.id, alpha.id])
            #expect(rig.log.stops == 0)
        }

        @Test func `a one-off deactivate does not touch on-demand, and says so`() async throws {
            let rig = try rig(.upNotArmed)
            #expect(rig.model.tunnelEffect(rig.a) == .deactivate)
            #expect(MacTunnelPagePresentation(model: rig.model, profile: rig.a).status.buttonTitle == MacStrings.deactivate)
            await rig.model.toggleActiveConnection()
            #expect(rig.log.stops == 1)
            #expect(rig.log.disarms.isEmpty)
        }

        @Test func `enable and disable on-demand name the tunnel and only arm or disarm`() async throws {
            let down = try rig(.ruleIdle)
            #expect(down.model.tunnelMenuCommand.title == "Enable on-demand for \u{201C}Alpha\u{201D}")
            #expect(down.model.tunnelMenuCommand.help?.contains("not activated now") == true)
            await down.model.toggleActiveConnection()
            #expect(down.log.arms == [down.a.id])
            #expect(down.log.stops == 0)
            let armed = try rig(.armedIdle)
            #expect(armed.model.tunnelMenuCommand.title == "Disable on-demand for \u{201C}Alpha\u{201D}")
            await armed.model.toggleActiveConnection()
            #expect(armed.log.disarms == [armed.a.id])
        }

        @Test func `Cancel names the tunnel being started and never changes an on-demand rule`() async throws {
            let rig = try rig(.armedUp)
            rig.model.pendingAction = .connecting(rig.b.id)
            rig.model.connectionRequestInFlight = true
            let command = rig.model.tunnelMenuCommand
            #expect(command.operation == .cancelActivation)
            #expect(command.target == rig.b.id)
            #expect(command.title == "Cancel activating \u{201C}Bravo\u{201D}")
            #expect(rig.model.canCancelOperation)
            await rig.model.toggleActiveConnection()
            #expect(rig.log.disarms.isEmpty)
            #expect(rig.log.stops == 1)
        }

        @Test(arguments: [MacPendingAction.disconnecting, .arming(UUID()), .disarming(UUID())])
        func `Cancel is not offered while a command that cannot be cancelled is running`(_ pending: MacPendingAction) throws {
            let rig = try rig(.armedUp)
            rig.model.pendingAction = pending
            let command = rig.model.tunnelMenuCommand
            #expect(command.operation == .none)
            #expect(!command.enabled)
            #expect(!command.title.hasPrefix("Cancel"))
            #expect(!rig.model.canCancelOperation)
        }

        @Test func `the cancel shortcut on a start the service reports stops it without disarming`() async throws {
            let rig = try rig(.preparing)
            #expect(rig.model.presentation.action == .cancel)
            #expect(rig.model.canCancelOperation)
            await rig.model.cancelOperation()
            #expect(rig.log.stops == 1)
            #expect(rig.log.disarms.isEmpty)
        }

        @Test func `the page button offers Cancel for a start in flight and not otherwise`() throws {
            let rig = try rig(.upNotArmed)
            #expect(MacTunnelPagePresentation(model: rig.model, profile: rig.b).status.buttonTitle == MacStrings.activate)
            rig.model.pendingAction = .connecting(rig.b.id)
            let pending = MacTunnelPagePresentation(model: rig.model, profile: rig.b).status
            #expect(pending.buttonTitle == MacStrings.cancel)
            #expect(pending.buttonEnabled)
            rig.model.pendingAction = .disconnecting
            #expect(!MacTunnelPagePresentation(model: rig.model, profile: rig.a).status.buttonEnabled)
        }

        // MARK: #35 General

        @Test func `clearing the selection with tunnels never leaves an empty detail pane`() throws {
            let rig = try rig(.upNotArmed)
            let model = rig.model
            model.selectedProfileID = nil
            #expect(model.shownProfile?.id == rig.a.id)
            model.repairSelection()
            #expect(model.selectedProfileID == rig.a.id)
            model.selectionBinding.wrappedValue = nil
            #expect(model.selectedProfile != nil)
            model.selectionBinding.wrappedValue = rig.b.id
            #expect(model.selectedProfileID == rig.b.id)
            #expect(model.tunnelChosen)
            model.profiles = []
            model.selectedProfileID = nil
            model.repairSelection()
            #expect(model.shownProfile == nil)
            #expect(model.selectedProfileID == nil)
        }

        @Test func `Import uses a Shift-Command shortcut so Command-I stays Get Info`() throws {
            let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            let source = try String(contentsOf: root.appending(path: "Apps/WGEXMac/WGEXMacApp.swift"), encoding: .utf8)
            #expect(source.contains(".keyboardShortcut(\"i\", modifiers: [.command, .shift])"))
            #expect(!source.contains(".keyboardShortcut(\"i\")"))
        }

        // MARK: #34 one owner in the menu

        private func menuShell(active: Bool = true, refuses: Bool = false) throws -> (MacShellModel, TunnelProfile, TunnelProfile) {
            let a = try complete("Alpha")
            let b = try complete("Bravo")
            var status = TunnelStatus(
                phase: active ? .active(Generation(rawValue: 1)) : .idle, protection: active ? .protected : .unprotected,
                transport: nil, health: .idle, recentEvents: [],
            )
            status.activeProfileID = active ? a.id : nil
            status.measuredAt = date
            let model = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(initial: .enabled), simulated: true),
                profiles: [a, b], status: status, now: date,
            )
            model.receiveService(.enabled)
            model.refusesIncompleteTunnels = refuses
            let sample = try TunnelStatistics(
                generation: 1, sampledAt: date, interfaceName: "utun7", listenPort: nil,
                peers: [.init(
                    publicKey: a.interface.publicKey, endpoint: Endpoint("203.0.113.7:51820"), lastHandshake: date.addingTimeInterval(-18),
                    rxBytes: 3000, txBytes: 300, persistentKeepalive: nil,
                )],
            )
            model.receiveStatistics(sample)
            return (model, a, b)
        }

        @Test func `during A to B only A is ticked and owns details, B has its own switching line`() throws {
            let (model, a, b) = try menuShell()
            model.pendingAction = .connecting(b.id)
            let rows = MacMenuPresentation(model: model).rows
            #expect(rows.filter(\.checked).map(\.id) == [a.id.uuidString])
            #expect(rows.first { $0.id == b.id.uuidString }?.checked == false)
            let detailRows = rows.filter { $0.indentation == 1 }
            let ownedByB = detailRows.filter { $0.id.hasPrefix(b.id.uuidString) }
            #expect(ownedByB.map(\.title) == ["Switching to \u{201C}Bravo\u{201D}…"])
            #expect(detailRows.filter { $0.id.hasPrefix(a.id.uuidString) }.count == 5)
            #expect(Set(rows.map(\.id)).count == rows.count)
            // B's row stays a command (it cancels), with wording that says so.
            #expect(rows.first { $0.id == b.id.uuidString }?.help?.contains("Stops activating") == true)
        }

        @Test func `a delayed stop leaves nobody ticked and B never inherits A's counters`() throws {
            let (model, _, b) = try menuShell(active: false)
            model.pendingAction = .connecting(b.id)
            let rows = MacMenuPresentation(model: model).rows
            #expect(rows.filter(\.checked).isEmpty)
            #expect(rows.filter { $0.indentation == 1 }.map(\.title) == ["Activating \u{201C}Bravo\u{201D}…"])
            #expect(!rows.contains { $0.title.hasPrefix("Download") || $0.title.hasPrefix("Handshake") })
        }

        @Test func `a cancelled change leaves A as the one selection`() throws {
            let (model, a, b) = try menuShell()
            model.pendingAction = .connecting(b.id)
            model.pendingAction = nil
            let rows = MacMenuPresentation(model: model).rows
            #expect(rows.filter(\.checked).map(\.id) == [a.id.uuidString])
            #expect(!rows.contains { $0.title.hasPrefix("Switching") })
        }
    }

    private extension MacCommandTargetTests {
        @Test func `row identifiers are unique and owner specific in every situation`() throws {
            for pending in [false, true] {
                for active in [false, true] {
                    let (model, _, b) = try menuShell(active: active)
                    if pending { model.pendingAction = .connecting(b.id) }
                    let ids = MacMenuPresentation(model: model).rows.map(\.id)
                    #expect(Set(ids).count == ids.count)
                    for id in ids where ![
                        "status",
                        "trial",
                        "reason",
                        "stateAction",
                        "tunnels",
                        "management",
                        "app",
                        "help",
                        "exit",
                        "updates",
                        "reportProblem",
                        "exportDiagnostics",
                        "manage",
                        "import",
                        "about",
                        "quit",
                    ].contains(id) && UUID(uuidString: id) == nil {
                        #expect(UUID(uuidString: String(id.prefix(36))) != nil, "\(id) names no tunnel")
                    }
                }
            }
        }

        @Test func `long names are shortened, management stays at the end and the full name is in the help`() throws {
            let (model, a, _) = try menuShell()
            let long = String(repeating: "Very long tunnel name ", count: 8)
            model.profiles[0].name = long
            let rows = MacMenuPresentation(model: model).rows
            let row = try #require(rows.first { $0.id == a.id.uuidString })
            #expect(row.title.count <= MacMenuPresentation.titleLimit)
            #expect(row.title.contains("…"))
            #expect(row.help?.contains(long) == true)
            #expect(rows.filter { !$0.separator }.suffix(6).map(\.title) == [
                "Manage Tunnels…", "Import Tunnels from File…", "About WGEX", "Report a Problem…", "Export Diagnostics…",
                "Quit WGEX (Tunnel Stays Up)",
            ])
            #expect(rows.filter { $0.indentation == 1 }.allSatisfy { $0.title.count <= MacMenuPresentation.titleLimit + 20 })
        }

        @Test func `an incomplete tunnel says it needs editing and cannot look ready to activate`() throws {
            let (model, _, _) = try menuShell(active: false, refuses: true)
            model.profiles.append(TunnelProfile(name: "Draft"))
            let rows = MacMenuPresentation(model: model).rows
            let draft = try #require(rows.first { $0.title == "Draft" })
            #expect(!draft.enabled)
            #expect(draft.help == MacStrings.activationNeedsAddressAndServer)
            let index = try #require(rows.firstIndex { $0.id == draft.id })
            #expect(rows[index + 1].title == MacStrings.menuNeedsEditing)
            #expect(rows.first { $0.title == "Bravo" }?.enabled == true)
        }

        // MARK: #34 a command is checked against the current row

        private func controller(
            _ model: MacShellModel,
            performed: @escaping (MacMenuPresentation.Command) -> Void,
        ) -> MacTextMenuController {
            MacTextMenuController(model: model, now: { date }, perform: performed)
        }

        private func choose(_ controller: MacTextMenuController, id: String) throws {
            let item = try #require(controller.menu.items.first { $0.identifier?.rawValue == id })
            let index = controller.menu.index(of: item)
            controller.menu.performActionForItem(at: index)
        }

        @Test func `a click goes through when the row is unchanged`() throws {
            let (model, _, b) = try menuShell()
            var performed: [MacMenuPresentation.Command] = []
            try choose(controller(model) { performed.append($0) }, id: b.id.uuidString)
            #expect(performed == [.tunnel(b.id)])
        }

        @Test func `a click queued before the row changed meaning or availability is dropped`() throws {
            let (model, _, b) = try menuShell()
            var performed: [MacMenuPresentation.Command] = []
            let menu = controller(model) { performed.append($0) }
            // The menu last showed "activate Bravo"; the state moves on before the click is handled and no refresh ran.
            model.pendingAction = .connecting(b.id)
            try choose(menu, id: b.id.uuidString)
            #expect(performed.isEmpty)
            model.pendingAction = nil
            menu.refresh()
            model.busy = true
            try choose(menu, id: b.id.uuidString)
            #expect(performed.isEmpty)
        }
    }
#endif
