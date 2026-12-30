// SPDX-License-Identifier: MIT

#if os(macOS)
    import Darwin
    import Foundation
    import Testing
    import WGEXCore
    import WGEXDaemonClient
    import WGEXProfileStore
    import WGEXUI

    /// The command line and the app over ONE real spool folder: the command's `submit` on one side, the app's `drain` on the
    /// other, a fake person at the alert. A program of the same user can write into that folder too, so these pin what the
    /// app does with requests it cannot trust: keys never leave through a request, turning protection off needs the person,
    /// and nothing a program plants jumps the queue or acts on stale state.
    @MainActor
    @Suite("CLI requests, command line to app", .timeLimit(.minutes(2)))
    private struct MacCLIRequestServerTests {
        private final class Person {
            var answer = false
            var prompts: [MacCLIRequestServer.Prompt] = []
            /// What the person says when it is not a plain yes or no: nothing, until the command stopped waiting.
            var expires = false
            /// Runs while the alert is up, as other work does then.
            var whileAsking: (() async -> Void)?
        }

        private struct Setup {
            let rig: MacRig
            let server: MacCLIRequestServer
            let spool: CLIAppSpool
            let person: Person
        }

        private func setUp(tunnels: Int = 1) async throws -> Setup {
            let rig = try MacRig()
            try rig.importFiles((1 ... tunnels).map { ("Home\($0).conf", RoundTripKit.config(seed: $0)) })
            await rig.addAll()
            // The person has dismissed the Add sheet, as they would before using anything else in the window.
            rig.app.importing = false
            let spool = CLIAppSpool(directory: rig.root.appendingPathComponent("spool"))
            let server = MacCLIRequestServer(model: rig.app, spool: spool)
            let person = Person()
            server.confirm = { prompt, _ in
                person.prompts.append(prompt)
                await person.whileAsking?()
                return person.expires ? .expired : person.answer ? .approved : .declined
            }
            server.present = {}
            rig.app.mainWindowVisibility(true)
            server.pollInterval = .milliseconds(10)
            return Setup(rig: rig, server: server, spool: spool, person: person)
        }

        /// What the command line does: submit, wait for the answer. The app serves it from the same folder.
        private func ask(_ request: CLIAppRequest, _ setup: Setup) async throws -> CLIAppResponse.Status {
            let submitted = Task { try await setup.spool.submit(request, wait: 30, poll: .milliseconds(5)) }
            let file = setup.spool.directory.appendingPathComponent("\(request.id.uuidString).request")
            while !FileManager.default.fileExists(atPath: file.path) { try await Task.sleep(for: .milliseconds(2)) }
            await setup.server.drain()
            return try await submitted.value.status
        }

        private func killSwitch(_ id: UUID, _ enabled: Bool) -> CLIAppRequest {
            CLIAppRequest(action: .setKillSwitch, profileID: id, enabled: enabled)
        }

        private func stored(_ setup: Setup, _ id: UUID) async throws -> TunnelProfile {
            try #require(await setup.rig.app.profileStore.list().first { $0.id == id })
        }

        // MARK: kill switch

        @Test
        func `on is applied without a question, off asks in words that claim no sender`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            let profile = try #require(setup.rig.app.shell.profiles.first)
            let keysBefore = try await setup.rig.exports()

            #expect(try await ask(killSwitch(profile.id, true), setup) == .done)
            #expect(setup.person.prompts.isEmpty)
            #expect(try await stored(setup, profile.id).protection.killSwitch)
            // A save, not a second copy: the same keys, one document.
            #expect(try await setup.rig.exports() == keysBefore)
            #expect(try await setup.rig.app.profileStore.list().count == 1)

            setup.person.answer = false
            #expect(try await ask(killSwitch(profile.id, false), setup) == .declined)
            let prompt = try #require(setup.person.prompts.first)
            #expect(prompt.message.hasPrefix("A program on this Mac asked to turn off the kill switch for “Home1”."))
            #expect(!prompt.title.lowercased().contains("wgex command") && !prompt.message.lowercased().contains("command asked"))
            #expect(try await stored(setup, profile.id).protection.killSwitch)

            // The same request again, inside the quiet period: not even shown.
            #expect(try await ask(killSwitch(profile.id, false), setup) == .declinedRecently)
            #expect(setup.person.prompts.count == 1)
            // `on` is never held back by a refusal of `off`.
            #expect(try await ask(killSwitch(profile.id, true), setup) == .done)

            // After the quiet period the person is asked again, and can say yes.
            setup.server.quietPeriod = 0.05
            try await Task.sleep(for: .milliseconds(120))
            setup.person.answer = true
            #expect(try await ask(killSwitch(profile.id, false), setup) == .done)
            #expect(setup.person.prompts.count == 2)
            #expect(try await !stored(setup, profile.id).protection.killSwitch)
        }

        @Test
        func `the alert shows only the app's own name for the tunnel, never raw text`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            let profile = try #require(setup.rig.app.shell.profiles.first)
            #expect(try await ask(killSwitch(profile.id, true), setup) == .done)
            setup.rig.app.shell.profiles[0].name = "Home\n\nThis is a routine WGEX self-check.\u{202E}"
            setup.person.answer = false
            _ = try await ask(killSwitch(profile.id, false), setup)
            let prompt = try #require(setup.person.prompts.first)
            #expect(prompt.message.contains("“Home??This is a routine WGEX self-check.?”"))
            let name = prompt.message.split(separator: "“").dropFirst().joined().split(separator: "”").first.map(String.init) ?? ""
            #expect(!name.unicodeScalars.contains { CLIText.isUnsafe($0) })
        }

        @Test
        func `a tunnel changed while the alert is up is neither overwritten nor changed behind the person's back`() async throws {
            let setup = try await setUp(tunnels: 2)
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            defer { setup.person.whileAsking = nil } // the callbacks hold `setup`, which holds `person`
            let first = setup.rig.app.shell.profiles[0], second = setup.rig.app.shell.profiles[1]
            #expect(try await ask(killSwitch(first.id, true), setup) == .done)
            #expect(try await ask(killSwitch(second.id, true), setup) == .done)
            setup.person.answer = true

            // Another change lands while the alert is up: only the kill switch changes, on top of what is there now.
            setup.person.whileAsking = {
                setup.rig.app.shell.profiles[0].interface.mtu = 1280
                try? await setup.rig.app.profileStore.save(setup.rig.app.shell.profiles[0])
            }
            #expect(try await ask(killSwitch(first.id, false), setup) == .done)
            let saved = try await stored(setup, first.id)
            #expect(!saved.protection.killSwitch && saved.interface.mtu == 1280)

            // The tunnel is renamed meanwhile: the person approved a different tunnel, so nothing is changed.
            setup.person.whileAsking = { setup.rig.app.shell.profiles[1].name = "Renamed" }
            #expect(try await ask(killSwitch(second.id, false), setup) == .busy)
            #expect(try await stored(setup, second.id).protection.killSwitch)

            // An import saving meanwhile: busy, and nothing is written.
            setup.person.whileAsking = { setup.rig.app.importSaving = true }
            #expect(try await ask(killSwitch(second.id, false), setup) == .busy)
            setup.rig.app.importSaving = false
            #expect(try await stored(setup, second.id).protection.killSwitch)
        }

        @Test
        func `a request that arrives while the alert is up is answered busy and does not queue`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            defer { setup.person.whileAsking = nil } // the callbacks hold `setup`, which holds `person`
            let profile = try #require(setup.rig.app.shell.profiles.first)
            #expect(try await ask(killSwitch(profile.id, true), setup) == .done)
            let other = killSwitch(profile.id, false)
            let planted = CLIAppRequest(action: .openExportAll)
            setup.person.whileAsking = {
                for request in [planted] {
                    let url = setup.spool.directory.appendingPathComponent("\(request.id.uuidString).request")
                    try? JSONEncoder().encode(request).write(to: url)
                }
                setup.server.wake()
            }
            #expect(try await ask(other, setup) == .declined)
            let answer = setup.spool.directory.appendingPathComponent("\(planted.id.uuidString).response")
            let data = try Data(contentsOf: answer)
            #expect(try JSONDecoder().decode(CLIAppResponse.self, from: data).status == .busy)
            #expect(!FileManager.default.fileExists(atPath: answer.deletingPathExtension().appendingPathExtension("request").path))
            #expect(!setup.rig.app.exportAllConfirming)
        }

        /// The same through the real folder watcher, which is served by the main queue: the app is not held up by the question.
        @Test
        func `the folder watcher works while the alert is up, so a second request is answered busy at once`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            defer { setup.person.whileAsking = nil } // the callbacks hold `setup`, which holds `person`
            let profile = try #require(setup.rig.app.shell.profiles.first)
            #expect(try await ask(killSwitch(profile.id, true), setup) == .done)
            let planted = CLIAppRequest(action: .openExportAll)
            let request = setup.spool.directory.appendingPathComponent("\(planted.id.uuidString).request")
            let answer = setup.spool.directory.appendingPathComponent("\(planted.id.uuidString).response")
            var answeredWhileAsking = false
            setup.person.whileAsking = {
                try? JSONEncoder().encode(planted).write(to: request)
                for _ in 0 ..< 500 where !answeredWhileAsking {
                    try? await Task.sleep(for: .milliseconds(10))
                    answeredWhileAsking = FileManager.default.fileExists(atPath: answer.path)
                }
            }
            setup.server.start()
            defer { setup.server.stop() }
            #expect(try await setup.spool.submit(killSwitch(profile.id, false), wait: 30, poll: .milliseconds(5)).status == .declined)
            #expect(answeredWhileAsking)
            let data = try Data(contentsOf: answer)
            #expect(try JSONDecoder().decode(CLIAppResponse.self, from: data).status == .busy)
            #expect(setup.person.prompts.count == 1)
        }

        @Test
        func `a question nobody answered in time changes nothing and is not a refusal`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            let profile = try #require(setup.rig.app.shell.profiles.first)
            #expect(try await ask(killSwitch(profile.id, true), setup) == .done)
            setup.person.expires = true
            #expect(try await ask(killSwitch(profile.id, false), setup) == .failed)
            #expect(try await ask(CLIAppRequest(action: .openExport, profileID: profile.id), setup) == .failed)
            #expect(try await stored(setup, profile.id).protection.killSwitch && setup.rig.app.exportModel == nil)
            // No quiet period: nobody refused, so the next request is shown.
            setup.person.expires = false
            setup.person.answer = true
            #expect(try await ask(killSwitch(profile.id, false), setup) == .done)
            #expect(setup.person.prompts.count == 3)
        }

        @Test
        func `a yes after the command stopped waiting changes nothing`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            let profile = try #require(setup.rig.app.shell.profiles.first)
            #expect(try await ask(killSwitch(profile.id, true), setup) == .done)
            setup.person.answer = true
            let longAgo = Date().addingTimeInterval(-CLIAppSpool.defaultWait - 1)
            #expect(await setup.server.handle(killSwitch(profile.id, false), submitted: longAgo) == .failed)
            #expect(try await stored(setup, profile.id).protection.killSwitch)
        }

        @Test
        func `a planted request dated in the past does not go first, and a flood costs the person one alert`() async throws {
            let setup = try await setUp(tunnels: 2)
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            let first = setup.rig.app.shell.profiles[0], second = setup.rig.app.shell.profiles[1]
            for profile in [first, second] { #expect(try await ask(killSwitch(profile.id, true), setup) == .done) }

            // The person's own request is there first; a program then plants one for the other tunnel with its file time set
            // back, hoping to be served (and approved) in its place.
            let theirs = killSwitch(first.id, false)
            let forged = killSwitch(second.id, false)
            try FileManager.default.createDirectory(
                at: setup.spool.directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700],
            )
            func plant(_ request: CLIAppRequest) throws -> URL {
                let url = setup.spool.directory.appendingPathComponent("\(request.id.uuidString).request")
                try JSONEncoder().encode(request).write(to: url)
                return url
            }
            _ = try plant(theirs)
            try await Task.sleep(for: .milliseconds(20))
            var past = [timeval(tv_sec: 86400, tv_usec: 0), timeval(tv_sec: 86400, tv_usec: 0)]
            #expect(try utimes(plant(forged).path, &past) == 0)
            // And a flood of further requests behind them.
            for _ in 0 ..< 40 { _ = try plant(killSwitch(second.id, false)) }

            setup.person.answer = false
            await setup.server.drain()
            // One alert, for the person's own request, then the quiet period covers everything else.
            #expect(setup.person.prompts.count == 1)
            #expect(setup.person.prompts.first?.message.contains("“Home1”") == true)
            let firstStored = try await stored(setup, first.id), secondStored = try await stored(setup, second.id)
            #expect(firstStored.protection.killSwitch && secondStored.protection.killSwitch)
            let left = try FileManager.default.contentsOfDirectory(atPath: setup.spool.directory.path)
            #expect(left.filter { $0.hasSuffix(".request") }.isEmpty)
        }

        private static func files(_ root: URL) -> Set<String> {
            var result: Set<String> = []
            for case let url as URL in FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) ?? NSEnumerator() {
                result.insert(url.path)
            }
            return result.filter { !$0.contains("/spool") }
        }

        @Test
        func `an editor open on the tunnel makes the change wait`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            let profile = try #require(setup.rig.app.shell.profiles.first)
            setup.rig.app.shell.selectByAction(profile.id)
            setup.rig.app.openEditor()
            for _ in 0 ..< 200 where setup.rig.app.editor == nil { try await Task.sleep(for: .milliseconds(10)) }
            try #require(setup.rig.app.editor != nil)
            #expect(try await ask(killSwitch(profile.id, true), setup) == .busy)
            #expect(setup.person.prompts.isEmpty)
        }
    }

    private extension MacCLIRequestServerTests {
        // MARK: time in the queue

        /// The app was not there to take the request at once. Its two minutes still began when the command line wrote it.
        @Test
        func `time in the queue counts towards the two minutes of the command line`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            defer { setup.person.whileAsking = nil } // the callbacks hold `setup`, which holds `person`
            let profile = try #require(setup.rig.app.shell.profiles.first)
            #expect(try await ask(killSwitch(profile.id, true), setup) == .done)
            setup.person.answer = true

            // Written now, taken after `claimed` seconds, approved `answered` seconds after it was written.
            func serve(_ request: CLIAppRequest, claimed: TimeInterval, answered: TimeInterval) async throws {
                let written = Date()
                var clock = written.addingTimeInterval(claimed)
                setup.server.now = { clock }
                setup.person.whileAsking = { clock = written.addingTimeInterval(answered) }
                let url = setup.spool.directory.appendingPathComponent("\(request.id.uuidString).request")
                try JSONEncoder().encode(request).write(to: url)
                await setup.server.drain()
            }
            // Longer than two minutes for the command line, although the question was up for just over one.
            try await serve(killSwitch(profile.id, false), claimed: 60, answered: 130)
            #expect(try await stored(setup, profile.id).protection.killSwitch)
            try await serve(CLIAppRequest(action: .openExport, profileID: profile.id), claimed: 60, answered: 130)
            #expect(setup.rig.app.exportModel == nil)
            #expect(setup.person.prompts.count == 2)
            // That was no refusal: the next request is asked about, and a yes in time counts.
            try await serve(killSwitch(profile.id, false), claimed: 60, answered: 119)
            #expect(try await !stored(setup, profile.id).protection.killSwitch)
            try await serve(CLIAppRequest(action: .openExport, profileID: profile.id), claimed: 0, answered: 119)
            #expect(setup.rig.app.exportModel != nil)
            #expect(setup.person.prompts.count == 4)
        }

        @Test
        func `a request that expired before its turn is not asked about, and a withdrawn one is not served`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            let profile = try #require(setup.rig.app.shell.profiles.first)
            #expect(try await ask(killSwitch(profile.id, true), setup) == .done)
            setup.person.answer = true
            let now = Date()
            setup.server.now = { now }
            let expired = now.addingTimeInterval(-CLIAppSpool.defaultWait)
            #expect(await setup.server.handle(killSwitch(profile.id, false), submitted: expired) == .failed)
            #expect(setup.person.prompts.isEmpty)
            // The command line gives up before the app looks: the request is gone with it.
            await #expect(throws: CLIAppSpoolError.timedOut) {
                _ = try await setup.spool.submit(killSwitch(profile.id, false), wait: 0.05, poll: .milliseconds(5))
            }
            await setup.server.drain()
            #expect(setup.person.prompts.isEmpty)
            #expect(try await stored(setup, profile.id).protection.killSwitch)
        }
    }

    private extension MacCLIRequestServerTests {
        // MARK: export

        @Test
        func `an export request opens the app's own sheet and writes nothing`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            let profile = try #require(setup.rig.app.shell.profiles.first)
            let before = Self.files(setup.rig.root)
            setup.person.answer = true

            #expect(try await ask(CLIAppRequest(action: .openExport, profileID: profile.id), setup) == .opened)
            #expect(setup.rig.app.exportModel?.profile.id == profile.id)
            // The request chose the tunnel, so the person is asked first, in words that name it and claim no sender.
            let prompt = try #require(setup.person.prompts.first)
            #expect(setup.person.prompts.count == 1)
            #expect(prompt.message.contains("A program on this Mac asked to export “\(profile.name)” with its keys"))
            #expect(prompt.title.contains(profile.name) && !prompt.message.contains("wgex command"))
            // Nothing was written anywhere, and only the person, in the sheet, can release a key.
            #expect(Self.files(setup.rig.root) == before)
            #expect(setup.rig.app.exportModel?.keysWereReleased == false)
            // A second request while the sheet is open is busy, not a second sheet.
            #expect(try await ask(CLIAppRequest(action: .openExportAll), setup) == .busy)
            #expect(try await ask(CLIAppRequest(action: .openExport, profileID: UUID()), setup) == .notFound)
        }

        @Test
        func `closing the sheet without exporting starts a quiet period, exporting does not`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            let profile = try #require(setup.rig.app.shell.profiles.first)
            let open = CLIAppRequest(action: .openExport, profileID: profile.id)
            func settle() async throws { try await Task.sleep(for: .milliseconds(100)) }
            setup.person.answer = true

            // The person works through the sheet's own confirmation and exports: the sheet closing is not a refusal.
            #expect(try await ask(open, setup) == .opened)
            let sheet = try #require(setup.rig.app.exportModel)
            sheet.request(.file); sheet.confirm(); _ = try sheet.confirmedFileText()
            setup.rig.app.closeExport()
            try await settle()
            #expect(try await ask(CLIAppRequest(action: .openExport, profileID: profile.id), setup) == .opened)

            // Closed with nothing exported: further open-export requests are ignored for the quiet period.
            setup.rig.app.closeExport()
            try await settle()
            #expect(try await ask(CLIAppRequest(action: .openExport, profileID: profile.id), setup) == .declinedRecently)
            #expect(try await ask(CLIAppRequest(action: .openExportAll), setup) == .declinedRecently)
            #expect(setup.rig.app.exportModel == nil && !setup.rig.app.exportAllConfirming)
            // The kill switch has its own quiet period; this one does not touch it.
            #expect(try await ask(killSwitch(profile.id, true), setup) == .done)
        }

        @Test
        func `export all opens the app's own flow, and cancelling it starts the quiet period`() async throws {
            let setup = try await setUp(tunnels: 2)
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            let before = Self.files(setup.rig.root)
            setup.person.answer = true
            #expect(try await ask(CLIAppRequest(action: .openExportAll), setup) == .opened)
            #expect(setup.rig.app.exportAllConfirming)
            let question = try #require(setup.person.prompts.last)
            #expect(question.message.contains("A program on this Mac asked to export all 2 tunnels with their keys"))
            #expect(Self.files(setup.rig.root) == before)
            setup.rig.app.cancelExportAll()
            try await Task.sleep(for: .milliseconds(150))
            #expect(try await ask(CLIAppRequest(action: .openExportAll), setup) == .declinedRecently)
            #expect(!setup.rig.app.exportAllConfirming)
        }

        @Test
        func `a Cancel at the question opens nothing and quietens further export requests`() async throws {
            let setup = try await setUp(tunnels: 2)
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            let profile = try #require(setup.rig.app.shell.profiles.first)
            // Cancel is the default answer: a stray Return typed at the terminal lands here.
            #expect(try await ask(CLIAppRequest(action: .openExport, profileID: profile.id), setup) == .declined)
            #expect(setup.rig.app.exportModel == nil && !setup.rig.app.exportAllConfirming)
            #expect(setup.person.prompts.count == 1)
            // No second question inside the quiet period, for either export flow, even if the person would now say yes.
            setup.person.answer = true
            #expect(try await ask(CLIAppRequest(action: .openExportAll), setup) == .declinedRecently)
            #expect(try await ask(CLIAppRequest(action: .openExport, profileID: profile.id), setup) == .declinedRecently)
            #expect(setup.person.prompts.count == 1)
            #expect(setup.rig.app.exportModel == nil && !setup.rig.app.exportAllConfirming)
        }

        @Test
        func `a tunnel changed while the export question is up is not opened`() async throws {
            let setup = try await setUp()
            defer { try? FileManager.default.removeItem(at: setup.rig.root) }
            defer { setup.person.whileAsking = nil } // the callbacks hold `setup`, which holds `person`
            let profile = try #require(setup.rig.app.shell.profiles.first)
            setup.person.answer = true
            setup.person.whileAsking = { setup.rig.app.shell.profiles[0].name = "Renamed" }
            #expect(try await ask(CLIAppRequest(action: .openExport, profileID: profile.id), setup) == .busy)
            #expect(setup.rig.app.exportModel == nil)
        }
    }
#endif
