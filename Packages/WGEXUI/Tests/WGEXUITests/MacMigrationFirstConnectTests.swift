// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// The first connection after migration: the self-test seam, the per-tunnel kill-switch save and the one-time suggestion.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacMigrationFirstConnectTests {
        private actor SelfTestLog: FirstConnectSelfTesting {
            private(set) var ran: [UUID] = []
            let outcome: FirstConnectSelfTestOutcome
            init(_ outcome: FirstConnectSelfTestOutcome) { self.outcome = outcome }
            func run(profileID: UUID) async -> FirstConnectSelfTestOutcome {
                ran.append(profileID)
                return outcome
            }
        }

        /// A self-test that waits until the test lets it finish: the minutes a real one takes.
        private actor GatedSelfTest: FirstConnectSelfTesting {
            private(set) var started = false
            private var opened = false
            private var gate: CheckedContinuation<Void, Never>?
            func run(profileID _: UUID) async -> FirstConnectSelfTestOutcome {
                guard gate == nil else {
                    Issue.record("A second self-test started while one was waiting")
                    return .notRun
                }
                started = true
                if !opened { await withCheckedContinuation { gate = $0 } }
                return .passed
            }

            /// Also keeps a run that has not reached the gate yet from waiting there.
            func open() { opened = true; gate?.resume(); gate = nil }
        }

        /// A bounded wait that also ends on cancellation; a self-test that never starts is released and its caller joined.
        private func requireStarted(_ gate: GatedSelfTest, by running: Task<Void, Never>) async throws {
            var waits = 0
            while await !gate.started, waits < 5000, !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(1))
                waits += 1
            }
            let started = await gate.started
            if !started {
                await gate.open()
                await running.value
            }
            try #require(started, "the self-test never started")
        }

        private func finished(killSwitch: Bool, ids: [UUID]) -> MacShellModel {
            let shell = MigrationTestScan.shell(path: ids)
            shell.setKillSwitchChoice(killSwitch)
            shell.finishMigrationSetup()
            return shell
        }

        private func receiveActive(_ shell: MacShellModel, _ id: UUID, handshake: Bool = true) {
            var status = TunnelStatus.idle
            status.phase = .active(Generation(rawValue: 1)); status.protection = .protected; status.activeProfileID = id
            status.measuredAt = Date()
            // The connection began a moment ago; its handshake came after that, unless the test says it has not.
            let began = Date().addingTimeInterval(-10)
            shell.receive(status, at: began)
            if handshake { status.health.lastHandshake = Date().addingTimeInterval(-1) }
            shell.receive(status, at: Date())
        }

        // MARK: Each tunnel on its own first connection (S2)

        @Test func `the choice is applied to each migrated tunnel only after that tunnel's own first connection`() async {
            let ids = [UUID(), UUID()]
            let shell = finished(killSwitch: true, ids: ids)
            var applied: [UUID] = []
            let save: (UUID) async -> MigrationKillSwitchSave = { applied.append($0); return .saved }
            #expect(shell.preferences.migration.firstConnectIDs == ids)
            receiveActive(shell, ids[0])
            await shell.firstConnectReached(ids[0], applyKillSwitch: save)
            await shell.firstConnectReached(ids[0], applyKillSwitch: save)
            #expect(applied == [ids[0]], "the second tunnel has not connected: nothing is saved on it")
            #expect(shell.preferences.migration.killSwitchPending == [ids[1]])
            #expect(shell.preferences.migration.firstConnectIDs == [ids[1]])
            #expect(!shell.showsOldSetupSuggestion, "one tested tunnel says nothing about the other")
            #expect(shell.migrationWork() == nil, "and nothing offers to save it before it connects")
            receiveActive(shell, ids[1])
            await shell.firstConnectReached(ids[1], applyKillSwitch: save)
            #expect(applied == ids)
            #expect(shell.preferences.migration.killSwitchPending.isEmpty && shell.preferences.migration.firstConnectIDs.isEmpty)
            #expect(shell.showsOldSetupSuggestion)
            #expect(!shell.killSwitchNotApplied)
        }

        @Test func `a tunnel the migration did not import never gets a first connection or the kill switch`() {
            let migrated = UUID(), older = UUID()
            let shell = finished(killSwitch: true, ids: [migrated])
            // Scenario 1: setup is run again while an older WGEX tunnel is connected.
            receiveActive(shell, older)
            #expect(shell.firstConnectCandidate == nil)
            #expect(shell.migrationWork() == nil)
            // Scenario 2: a tunnel imported later through the menu is connected first.
            let later = UUID()
            receiveActive(shell, later)
            #expect(shell.migrationWork() == nil)
            receiveActive(shell, migrated)
            #expect(shell.firstConnectCandidate == migrated)
        }

        @Test func `a kill switch left off is applied to nothing, and the suggestion still comes`() async {
            let ids = [UUID()]
            let shell = finished(killSwitch: false, ids: ids)
            var applied = 0
            receiveActive(shell, ids[0])
            await shell.firstConnectReached(ids[0]) { _ in applied += 1; return .saved }
            #expect(applied == 0)
            #expect(shell.preferences.migration.suggestionPending)
            #expect(shell.migrationWork() == nil)
        }

        @Test func `a failed self-test applies nothing, says why, and keeps the tunnel waiting`() async {
            let ids = [UUID()]
            let shell = finished(killSwitch: true, ids: ids)
            let log = SelfTestLog(.failed(reason: "no handshake with the server"))
            shell.migration.selfTest = log
            var applied = 0
            receiveActive(shell, ids[0])
            await shell.firstConnectReached(ids[0]) { _ in applied += 1; return .saved }
            #expect(await log.ran == [ids[0]])
            #expect(applied == 0)
            #expect(shell.migration.selfTestFailure == MigrationCopy.selfTestFailed("no handshake with the server"))
            #expect(shell.migration.selfTestFailure?.contains("disconnected and removed its changes") == true)
            #expect(shell.migration.selfTestFailure?.contains("open WireGuard and turn your tunnel back on") == true)
            #expect(shell.preferences.migration.killSwitchPending == ids)
            #expect(shell.preferences.migration.firstConnectIDs == ids)
            #expect(!shell.preferences.migration.suggestionPending)
            receiveActive(shell, ids[0])
            #expect(shell.firstConnectCandidate == nil, "the connection that was tested is not tested again")
            shell.migration.selfTestFailure = nil
            #expect(shell.firstConnectCandidate == nil, "and dismissing the notice does not drop it for another test")
        }

        /// A connection that begins now: a new generation, after whatever ended before.
        private func connectAgain(_ shell: MacShellModel, _ id: UUID, generation: UInt64, handshake: Bool = true) {
            shell.receive(.idle, at: Date())
            var status = TunnelStatus.idle
            status.phase = .active(Generation(rawValue: generation)); status.protection = .protected; status.activeProfileID = id
            status.measuredAt = Date()
            shell.receive(status, at: Date())
            if handshake { status.health.lastHandshake = Date().addingTimeInterval(1) }
            shell.receive(status, at: Date())
        }

        @Test func `after a failed test the next connection of any waiting tunnel is tested, and the old notice goes`() async {
            let ids = [UUID(), UUID()]
            let shell = finished(killSwitch: true, ids: ids)
            shell.migration.selfTest = SelfTestLog(.failed(reason: "no handshake with the server"))
            receiveActive(shell, ids[0])
            await shell.firstConnectReached(ids[0]) { _ in .saved }
            #expect(shell.migration.selfTestFailure != nil)
            // Nothing was dismissed. The other tunnel connects: it is tested and gets its own kill switch.
            let log = SelfTestLog(.passed)
            shell.migration.selfTest = log
            connectAgain(shell, ids[1], generation: 2)
            #expect(shell.firstConnectCandidate == ids[1])
            var applied: [UUID] = []
            await shell.firstConnectReached(ids[1]) { applied.append($0); return .saved }
            #expect(applied == [ids[1]] && shell.migration.selfTestFailure == nil)
            // And so is the one that failed, on its next connection.
            connectAgain(shell, ids[0], generation: 3)
            #expect(shell.firstConnectCandidate == ids[0])
            await shell.firstConnectReached(ids[0]) { applied.append($0); return .saved }
            #expect(await log.ran == [ids[1], ids[0]])
            #expect(applied == [ids[1], ids[0]])
        }

        // MARK: A trial the service does not arm

        @Test func `with Lockdown on or a tunnel that starts before login the handshake counts and no test touches the connection`() async {
            for cause in ["lockdown", "before login"] {
                let id = UUID()
                let shell = finished(killSwitch: true, ids: [id])
                let log = SelfTestLog(.passed)
                shell.migration.selfTest = log
                if cause == "lockdown" {
                    shell.preferences.global.lockdown = true
                } else {
                    var other = TunnelProfile(name: "Office")
                    other.macOptions.startBeforeLogin = true
                    shell.profiles = [other]
                }
                receiveActive(shell, id, handshake: false)
                #expect(shell.migrationWork() == nil, Comment(rawValue: cause))
                connectAgain(shell, id, generation: 2)
                #expect(shell.migrationWork() == .firstConnect(id), Comment(rawValue: cause))
                var applied = 0
                await shell.firstConnectReached(id) { _ in applied += 1; return .saved }
                #expect(await log.ran.isEmpty, Comment(rawValue: cause))
                #expect(applied == 1 && shell.preferences.migration.firstConnectIDs.isEmpty, Comment(rawValue: cause))
            }
        }

        @Test func `a trial the service refuses is not asked for again, and the ordinary connection's handshake counts`() async {
            let id = UUID()
            let shell = finished(killSwitch: true, ids: [id])
            let log = SelfTestLog(.notRun)
            shell.migration.selfTest = log
            receiveActive(shell, id, handshake: false)
            #expect(shell.migrationWork() == .firstConnect(id))
            var applied = 0
            await shell.firstConnectReached(id) { _ in applied += 1; return .saved }
            #expect(shell.migrationWork() == nil && shell.migration.selfTestFailure == nil)
            connectAgain(shell, id, generation: 2)
            #expect(shell.migrationWork() == .firstConnect(id))
            await shell.firstConnectReached(id) { _ in applied += 1; return .saved }
            #expect(await log.ran == [id])
            #expect(applied == 1)
        }
    }

    private extension MacMigrationFirstConnectTests {
        // MARK: A connect in flight (S3)

        @Test func `nothing is offered while a connect or a restart is still in flight`() {
            let id = UUID()
            let shell = finished(killSwitch: true, ids: [id])
            receiveActive(shell, id)
            #expect(shell.firstConnectCandidate == id)
            shell.connectionRequestInFlight = true
            #expect(shell.migrationWork() == nil)
            shell.connectionRequestInFlight = false
            shell.pendingAction = .connecting(id)
            #expect(shell.migrationWork() == nil)
            shell.pendingAction = nil
            shell.busy = true
            #expect(shell.migrationWork() == nil)
            shell.busy = false
            #expect(shell.firstConnectCandidate == id)
        }

        // MARK: A handshake of its own, while the self-test is a no-op (blocker 1)

        @Test func `with no real self-test the kill switch waits for a handshake newer than the connection start`() async {
            let id = UUID()
            let shell = finished(killSwitch: true, ids: [id])
            #expect(!shell.migration.selfTest.performsTest)
            receiveActive(shell, id, handshake: false)
            #expect(shell.migrationWork() == nil, "active is not proof: a wrong endpoint or key reaches it too")
            var applied = 0
            await shell.firstConnectReached(id) { _ in applied += 1; return .saved }
            #expect(applied == 0 && shell.preferences.migration.firstConnectIDs == [id])
            #expect(shell.preferences.migration.killSwitchPending == [id])
            // A handshake from before this connection began is an earlier session's, not this one's.
            var status = shell.status
            status.health.lastHandshake = Date().addingTimeInterval(-3600)
            shell.receive(status, at: Date())
            #expect(shell.migrationWork() == nil)
            // The connection's own handshake.
            status.health.lastHandshake = Date()
            shell.receive(status, at: Date().addingTimeInterval(1))
            #expect(shell.migrationWork() == .firstConnect(id))
            await shell.firstConnectReached(id) { _ in applied += 1; return .saved }
            #expect(applied == 1 && shell.preferences.migration.firstConnectIDs.isEmpty)
        }

        @Test func `a reconnect starts a new connection, whose handshake must be new too`() {
            let id = UUID()
            let shell = finished(killSwitch: true, ids: [id])
            receiveActive(shell, id)
            #expect(shell.firstConnectCandidate == id)
            var status = shell.status
            status.phase = .active(Generation(rawValue: 2))
            shell.receive(status, at: Date().addingTimeInterval(5))
            #expect(shell.migrationWork() == nil, "the old handshake predates generation 2")
        }

        @Test func `a self-test that reports not run is held to the handshake too`() async {
            let id = UUID()
            let shell = finished(killSwitch: true, ids: [id])
            shell.migration.selfTest = SelfTestLog(.notRun)
            receiveActive(shell, id, handshake: false)
            var applied = 0
            await shell.firstConnectReached(id) { _ in applied += 1; return .saved }
            #expect(applied == 0 && shell.preferences.migration.firstConnectIDs == [id])
        }

        // MARK: The world moved during the self-test (S3)

        @Test func `nothing is applied when a connect, a restart or a stop happened during the self-test`() async throws {
            for change in ["connect", "pending", "busy", "stopped", "other tunnel"] {
                let id = UUID()
                let shell = finished(killSwitch: true, ids: [id])
                let gate = GatedSelfTest()
                shell.migration.selfTest = gate
                receiveActive(shell, id)
                var applied = 0
                let running = Task { await shell.firstConnectReached(id) { _ in applied += 1; return .saved } }
                try await requireStarted(gate, by: running)
                switch change {
                case "connect": shell.connectionRequestInFlight = true
                case "pending": shell.pendingAction = .connecting(id)
                case "busy": shell.busy = true
                case "stopped": shell.receive(.idle, at: Date())
                default: receiveActive(shell, UUID())
                }
                await gate.open()
                await running.value
                #expect(applied == 0, Comment(rawValue: change))
                #expect(shell.preferences.migration.firstConnectIDs == [id], Comment(rawValue: change))
                #expect(shell.preferences.migration.killSwitchPending == [id], Comment(rawValue: change))
            }
        }

        // MARK: A quit or a failed save (S5)

        @Test func `a self-test that is still running keeps the choice stored and refuses a second run`() async throws {
            let id = UUID()
            let shell = finished(killSwitch: true, ids: [id])
            let gate = GatedSelfTest()
            shell.migration.selfTest = gate
            var applied = 0
            let save: (UUID) async -> MigrationKillSwitchSave = { _ in applied += 1; return .saved }
            receiveActive(shell, id)
            let running = Task { await shell.firstConnectReached(id, applyKillSwitch: save) }
            try await requireStarted(gate, by: running)
            // A quit here loses nothing: the tunnel and its pending save are both still on the record.
            #expect(shell.preferences.migration.firstConnectIDs == [id] && shell.preferences.migration.killSwitchPending == [id])
            #expect(shell.migration.workInProgress)
            receiveActive(shell, id)
            #expect(shell.migrationWork() == nil)
            await shell.firstConnectReached(id, applyKillSwitch: save)
            #expect(applied == 0)
            await gate.open()
            await running.value
            #expect(applied == 1 && !shell.migration.workInProgress)
            #expect(shell.preferences.migration.killSwitchPending.isEmpty)
        }

        @Test func `a failed save stays pending, is said, survives a relaunch and is retried then, not in a loop`() async throws {
            let id = UUID()
            let shell = finished(killSwitch: true, ids: [id])
            receiveActive(shell, id)
            await shell.firstConnectReached(id) { _ in .failed }
            #expect(shell.killSwitchNotApplied)
            #expect(shell.preferences.migration.killSwitchPending == [id])
            #expect(shell.preferences.migration.suggestionPending)
            #expect(shell.migrationWork() == nil, "one attempt per run: no loop")
            // Relaunch: the record is all that is left.
            let stored = try JSONDecoder().decode(MacPreferences.self, from: JSONEncoder().encode(shell.preferences))
            let relaunched = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true), preferences: stored,
            )
            #expect(relaunched.killSwitchNotApplied)
            #expect(relaunched.migrationWork() == .applyKillSwitch(id))
            await relaunched.performMigrationWork(.applyKillSwitch(id)) { _ in .saved }
            #expect(relaunched.preferences.migration.killSwitchPending.isEmpty)
            #expect(!relaunched.killSwitchNotApplied, "the notice goes once nothing is left to save")
            #expect(relaunched.migrationWork() == nil)
        }

        @Test func `a save that waits for an open editor stays pending and is offered when the editor is not on that tunnel`() async {
            let id = UUID()
            let shell = finished(killSwitch: true, ids: [id])
            receiveActive(shell, id)
            await shell.firstConnectReached(id) { _ in .deferred }
            #expect(shell.preferences.migration.killSwitchPending == [id])
            #expect(!shell.killSwitchNotApplied)
            #expect(shell.migrationWork(editorOpenOn: id) == nil)
            #expect(shell.migrationWork(editorOpenOn: UUID()) == .applyKillSwitch(id))
            #expect(shell.migrationWork(editorOpenOn: nil) == .applyKillSwitch(id))
        }

        // MARK: Suggestion and candidate

        @Test func `the old setup suggestion is one time`() async {
            let ids = [UUID()]
            let shell = finished(killSwitch: false, ids: ids)
            receiveActive(shell, ids[0])
            await shell.firstConnectReached(ids[0]) { _ in .saved }
            #expect(shell.preferences.migration.suggestionPending)
            #expect(MigrationCopy.removeOldSetup(keep: []).contains("1. Open the WireGuard app and choose Manage Tunnels."))
            #expect(MigrationCopy.removeOldSetup(keep: []).contains("2. Open the WireGuard app and turn your tunnel on"))
            shell.dismissOldSetupSuggestion()
            #expect(!shell.preferences.migration.suggestionPending)
            shell.finishMigrationSetup()
            receiveActive(shell, ids[0])
            await shell.firstConnectReached(ids[0]) { _ in .saved }
            #expect(!shell.preferences.migration.suggestionPending)
        }

        @Test func `the first connection is only offered while setup left one waiting and a migrated tunnel is active`() {
            let id = UUID()
            let shell = MigrationTestScan.shell(path: [id])
            #expect(shell.firstConnectCandidate == nil)
            shell.finishMigrationSetup()
            #expect(shell.firstConnectCandidate == nil) // idle
            receiveActive(shell, id)
            #expect(shell.firstConnectCandidate == id)
        }
    }
#endif
