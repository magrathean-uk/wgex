// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// The first-connection test in plain sight: its steps while it runs, Cancel Test, and the plain sentence when another VPN
    /// is in the way. What is decided here is what the window shows and what is left behind, never what the service does.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacFirstConnectTestShownTests {
        /// A test that runs until it is cancelled or let go, as the minutes a real one takes. Cancelling answers `.cancelled`.
        private actor Cancellable: FirstConnectSelfTesting {
            private(set) var started = false
            private(set) var cancelCalls = 0
            private var gate: CheckedContinuation<FirstConnectSelfTestOutcome, Never>?

            func run(profileID _: UUID) async -> FirstConnectSelfTestOutcome {
                started = true
                return await withCheckedContinuation { gate = $0 }
            }

            func cancel(profileID _: UUID) async {
                cancelCalls += 1
                gate?.resume(returning: .cancelled); gate = nil
            }

            func finish(_ outcome: FirstConnectSelfTestOutcome) { gate?.resume(returning: outcome); gate = nil }
        }

        private struct Refused: FirstConnectSelfTesting {
            func run(profileID _: UUID) async -> FirstConnectSelfTestOutcome { .anotherVPNActive }
        }

        private func migrated(_ id: UUID, killSwitch: Bool = true) -> MacShellModel {
            let shell = MigrationTestScan.shell(path: [id])
            shell.setKillSwitchChoice(killSwitch)
            shell.finishMigrationSetup()
            return shell
        }

        private func receiveActive(_ shell: MacShellModel, _ id: UUID, handshake: Date? = nil) {
            var status = TunnelStatus.idle
            status.phase = .active(Generation(rawValue: 1)); status.protection = .protected; status.activeProfileID = id
            status.measuredAt = Date()
            status.health.lastHandshake = handshake
            shell.receive(status, at: Date())
        }

        // MARK: Steps as they happen

        @Test func `the steps show the handshake first, then the lookup and the web request, and only from this test's own handshake`() {
            let began = Date(timeIntervalSince1970: 1_800_000_000)
            let run = FirstConnectProgress(profileID: UUID(), startedAt: began)
            let titles = ["Handshake with the server", "DNS lookup through the tunnel", "Secure web request through the tunnel"]

            let waiting = run.rows(lastHandshake: nil)
            #expect(waiting.map(\.title) == titles, "the names the guide already uses")
            #expect(waiting.map(\.state) == [.checking, .waiting, .waiting])
            // A handshake from the connection that came before proves nothing about this test.
            #expect(run.rows(lastHandshake: began.addingTimeInterval(-30)).map(\.state) == [.checking, .waiting, .waiting])
            #expect(run.rows(lastHandshake: began.addingTimeInterval(2)).map(\.state) == [.passed, .checking, .checking])
        }

        @Test func `the window shows the steps only while the test runs, and the verdict replaces them`() async {
            let id = UUID()
            let shell = migrated(id)
            let test = Cancellable()
            shell.migration.selfTest = test
            #expect(shell.firstConnectRows == nil)
            receiveActive(shell, id)
            let running = Task { await shell.firstConnectReached(id) { _ in .saved } }
            while await !test.started { await Task.yield() }
            #expect(shell.firstConnectRows?.first?.state == .checking)
            // The tunnel's handshake arrives while the test runs.
            receiveActive(shell, id, handshake: Date().addingTimeInterval(5))
            #expect(shell.firstConnectRows?.map(\.state) == [.passed, .checking, .checking])
            await test.finish(.failed(reason: "no traffic came back through the tunnel"))
            await running.value
            #expect(shell.firstConnectRows == nil)
            #expect(shell.migration.selfTestFailure == MigrationCopy.selfTestFailed("no traffic came back through the tunnel"))
        }

        @Test func `another tunnel's handshake is not shown as the tested tunnel's`() async {
            let id = UUID()
            let shell = migrated(id)
            let test = Cancellable()
            shell.migration.selfTest = test
            receiveActive(shell, id)
            let running = Task { await shell.firstConnectReached(id) { _ in .saved } }
            while await !test.started { await Task.yield() }
            receiveActive(shell, UUID(), handshake: Date().addingTimeInterval(5))
            #expect(shell.firstConnectRows?.map(\.state) == [.checking, .waiting, .waiting])
            receiveActive(shell, id, handshake: Date().addingTimeInterval(-30))
            #expect(shell.firstConnectRows?.map(\.state) == [.checking, .waiting, .waiting])
            await test.finish(.failed(reason: "no traffic came back through the tunnel"))
            await running.value
        }

        // MARK: Cancel

        @Test func `Cancel Test ends the test once and leaves the tunnel saved, nothing applied and the kill switch still pending`() async {
            let id = UUID()
            let shell = migrated(id)
            let test = Cancellable()
            shell.migration.selfTest = test
            receiveActive(shell, id)
            var applied = 0
            let running = Task { await shell.firstConnectReached(id) { _ in applied += 1; return .saved } }
            while await !test.started { await Task.yield() }

            await shell.cancelFirstConnectTest()
            await shell.cancelFirstConnectTest() // a second press asks for nothing more
            await running.value

            #expect(await test.cancelCalls == 1)
            #expect(shell.migration.firstConnect == nil)
            #expect(shell.migration.selfTestFailure == MigrationCopy.selfTestCancelled)
            #expect(applied == 0)
            // Not proven, not given up: the next connection is tested again, and the choice is still waiting for it.
            #expect(shell.preferences.migration.firstConnectIDs == [id])
            #expect(shell.preferences.migration.killSwitchPending == [id])
            #expect(!shell.preferences.migration.suggestionPending)
        }

        @Test func `Cancel Test with no test running does nothing`() async {
            let shell = migrated(UUID())
            let test = Cancellable()
            shell.migration.selfTest = test
            await shell.cancelFirstConnectTest()
            #expect(await test.cancelCalls == 0)
            #expect(shell.migration.selfTestFailure == nil)
        }

        // MARK: Another VPN is active

        @Test func `a start refused for another VPN is said plainly and applies nothing`() async {
            let id = UUID()
            let shell = migrated(id)
            shell.migration.selfTest = Refused()
            receiveActive(shell, id)
            var applied = 0
            await shell.firstConnectReached(id) { _ in applied += 1; return .saved }
            let notice = shell.migration.selfTestFailure ?? ""
            #expect(notice == MigrationCopy.selfTestAnotherVPN)
            #expect(notice.contains("another VPN, or the official WireGuard app, seems to be connected"))
            #expect(!notice.contains("turn your tunnel back on"))
            #expect(applied == 0 && shell.preferences.migration.firstConnectIDs == [id])
        }

        @Test func `the service's refusal reads as another VPN everywhere an error is shown, and nowhere else`() {
            let copy = MacErrorCopy(tunnel: .anotherVPNActive)
            #expect(copy == MacErrorCopy(.anotherVPN))
            #expect(copy.message.contains("Another VPN, or the official WireGuard app, seems to be connected"))
            #expect(copy.message.contains("Turn the other VPN off first"))
            #expect(MacErrorCopy(tunnel: .backendUnavailable) != copy)
            #expect(EventDescription.errorText(.anotherVPNActive) == "another VPN is active")
        }

        // MARK: Failed state on the tunnel page

        @Test func `a failed tunnel page says how to get out, and names another VPN when that is the cause`() {
            func page(_ phase: TunnelPhase, protection: ProtectionState) -> String? {
                let profile = TunnelProfile(name: "Home")
                var status = TunnelStatus.idle
                status.phase = phase; status.protection = protection; status.activeProfileID = profile.id
                status.measuredAt = Date()
                let model = MacShellModel(
                    dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(initial: .enabled), simulated: true),
                    profiles: [profile], status: status,
                )
                model.receiveService(.enabled)
                let note = MacTunnelPagePresentation(model: model, profile: profile).status.failedNote
                // Sign In to This Network… is named exactly when the service offers it.
                if let note { #expect(note.contains("Sign In to This Network…") == model.signInOffered) }
                return note
            }
            let generic = page(.failed(.timedOut, blockedByPolicy: false, needsSecrets: false), protection: .unprotected)
            #expect(generic?.contains("Other apps cannot look up names") == true)
            #expect(generic?.contains("Choose Deactivate") == true)
            #expect(generic?.contains("Another VPN") == false)

            let other = page(.failed(.anotherVPNActive, blockedByPolicy: false, needsSecrets: false), protection: .unprotected)
            #expect(other?.hasPrefix("Another VPN, or the official WireGuard app, seems to be connected.") == true)
            #expect(other?.contains("Choose Deactivate") == true)

            // Without the keys the service has lifted its lookup block, and signing in to a Wi-Fi would not help.
            let keys = page(.failed(.secretsUnavailable, blockedByPolicy: false, needsSecrets: true), protection: .unprotected)
            #expect(keys == ReconnectingCopy.failedWithoutKeys)
            #expect(keys?.contains("look up names") == false)
            let blocked = page(.failed(.secretsUnavailable, blockedByPolicy: true, needsSecrets: true), protection: .blocked)
            #expect(blocked?.contains("Sign In to This Network…") == true)

            #expect(page(.active(Generation(rawValue: 1)), protection: .protected) == nil)
        }
    }
#endif
