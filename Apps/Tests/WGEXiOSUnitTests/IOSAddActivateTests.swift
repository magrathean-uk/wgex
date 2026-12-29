// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
// The fake backend links only into Debug and Lab builds; Release never imports WGEXTesting.
#if DEBUG || WGEX_LAB_BUILD
    import Foundation
    import Testing
    @testable import WGEX
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// #27, #28, #37 and #38 against the fake backend: Add and Activate names its tunnel, a rejected save keeps the editor
    /// dirty, protection is edited per tunnel and every deletion route reports its reason.
    @MainActor @Suite(.serialized)
    private struct IOSAddActivateTests {
        private func queueReview(_ model: AppModel, name: String, connect: Bool) throws {
            try model.importFile(Data(TunnelListSupport.configuration().utf8), name: name, isArchive: false)
            let review = try #require(model.review)
            #expect(review.confirm { profile, secrets in try model.importReviewed(profile, secrets: secrets, connect: connect) })
        }

        private func calls(_ fake: FakeTunnelBackend) -> [FakeTunnelBackend.Call] {
            fake.calls.filter {
                switch $0 {
                case .start, .stop: true
                default: false
                }
            }
        }

        // MARK: #28

        @Test
        func `Add alone leaves the running tunnel running`() async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home"])
            let home = model.profiles[0].id
            await model.setTunnel(home, on: true)
            try await TunnelListSupport.until { model.isTunnelOn(home) }
            try queueReview(model, name: "Office", connect: false)
            try await TunnelListSupport.until { model.profiles.count == 2 && !model.isBusy }
            #expect(model.isTunnelOn(home))
            #expect(model.importOutcome == nil)
            #expect(calls(fake) == [.start(home, transport: nil)])
            await TunnelListSupport.finish(model, runner)
        }

        @Test
        func `cancelling the switch saves nothing and leaves the running tunnel alone`() async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home"])
            let home = model.profiles[0].id
            await model.setTunnel(home, on: true)
            try await TunnelListSupport.until { model.isTunnelOn(home) }
            try queueReview(model, name: "Office", connect: true)
            let request = try #require(model.switchRequest)
            #expect(request == IOSSwitchRequest(runningName: "Home", incomingName: "Office", runningID: home))
            #expect(model.profiles.count == 1)
            model.cancelSwitch()
            #expect(model.switchRequest == nil)
            #expect(model.profiles.count == 1)
            #expect(model.isTunnelOn(home))
            #expect(calls(fake) == [.start(home, transport: nil)])
            await TunnelListSupport.finish(model, runner)
        }

        @Test
        func `confirming the switch starts the reviewed tunnel and reports its own result`() async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home"])
            let home = model.profiles[0].id
            await model.setTunnel(home, on: true)
            try await TunnelListSupport.until { model.isTunnelOn(home) }
            model.watch.replyTiming = (.milliseconds(50), .milliseconds(10))
            try queueReview(model, name: "Office", connect: true)
            await model.confirmSwitch()
            let office = try #require(model.profiles.first { $0.name == "Office" }).id
            #expect(model.importOutcome?.profileID == office)
            #expect(model.switchRequest == nil)
            #expect(calls(fake) == [.start(home, transport: nil), .stop(home), .start(office, transport: nil)])
            try await TunnelListSupport.until { model.isTunnelOn(office) }
            // On is not yet an answer: the result stays open until a sample shows a handshake, and says so after a while.
            try await TunnelListSupport.until { model.importOutcome?.start == .noReply(quiet: false) }
            #expect(model.importOutcome?.startLine.contains("has not answered") == true)
            let peer = try PeerStatistics(
                publicKey: PrivateKey.generate().publicKey(), endpoint: nil, lastHandshake: .now, rxBytes: 92, txBytes: 148,
                persistentKeepalive: nil,
            )
            fake.setStatistics(TunnelStatistics(
                generation: 1, sampledAt: .now, interfaceName: nil, listenPort: nil, peers: [peer],
            ))
            try await TunnelListSupport.until { model.importOutcome?.start == .started }
            await TunnelListSupport.finish(model, runner)
        }

        @Test
        func `a failed start keeps the saved profile and says what is connected`() async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig([])
            fake.faults.arm("start", error: TunnelError.backendUnavailable)
            try queueReview(model, name: "Office", connect: true)
            try await TunnelListSupport.until { model.importOutcome?.isFinished == true }
            let outcome = try #require(model.importOutcome)
            #expect(model.profiles.map(\.name) == ["Office"])
            #expect(try await model.store.list().map(\.name) == ["Office"])
            guard case let .failed(connection) = outcome.start else { Issue.record("expected a failed start"); return }
            #expect(connection == "Nothing is connected.")
            #expect(outcome.savedLine == "“Office” was saved.")
            #expect(outcome.startLine.contains("could not be started"))
            await TunnelListSupport.finish(model, runner)
        }

        // MARK: #37

        @Test
        func `a rejected save throws, keeps the editor dirty and a retry succeeds`() async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home"])
            let home = try #require(model.profiles.first)
            await model.openEditor(home)
            let editor = try #require(model.editor)
            editor.draft.name = "Renamed"
            fake.faults.arm("install", error: TunnelError.backendUnavailable)
            await #expect(throws: EditorSaveRejected.self) {
                try await editor.save { profile, secrets in try await model.saveEditor(profile, secrets: secrets) }
            }
            #expect(editor.isDirty)
            #expect(model.editor === editor)
            #expect(model.profiles.first?.name == "Home")
            #expect(model.operationMessage == nil)
            #expect(editor.saveStage == .failed(IOSEditFeedback.notSaved("Home")))
            try await editor.save { profile, secrets in try await model.saveEditor(profile, secrets: secrets) }
            #expect(!editor.isDirty)
            #expect(model.profiles.first?.name == "Renamed")
            #expect(model.editor == nil)
            await TunnelListSupport.finish(model, runner)
        }

        // MARK: #27

        @Test
        func `protection is saved for the named tunnel whichever tunnel runs`() async throws {
            let (model, _, runner) = try await TunnelListSupport.rig(["Home", "Office"])
            let home = model.profiles[0].id, office = model.profiles[1].id
            await model.setTunnel(home, on: true)
            try await TunnelListSupport.until { model.isTunnelOn(home) }
            var policy = model.profiles[1].protection
            policy.dnsPolicy = .split(["office.example"])
            #expect(await model.saveProtection(policy, for: office))
            #expect(model.profiles[1].protection.dnsPolicy == .split(["office.example"]))
            #expect(model.profiles[0].protection.dnsPolicy != .split(["office.example"]))
            #expect(try await model.store.load(office).protection.dnsPolicy == .split(["office.example"]))
            #expect(try await model.store.load(home).protection.dnsPolicy != .split(["office.example"]))
            await TunnelListSupport.finish(model, runner)
        }

        @Test
        func `a selection that moves while the preferences are saved writes no protection onto another tunnel`() async throws {
            let (model, _, runner) = try await TunnelListSupport.rig(["Home", "Office"])
            let home = model.profiles[0].id, office = model.profiles[1].id
            var policy = model.profiles[1].protection
            policy.dnsPolicy = .split(["office.example"])
            #expect(await model.saveProtection(policy, for: office))
            model.selectedProfileID = home
            let before = try await model.store.load(home).protection
            let saving = Task { await model.savePreferences() }
            await Task.yield()
            model.selectedProfileID = office
            await saving.value
            #expect(try await model.store.load(home).protection == before)
            #expect(try await model.store.load(office).protection == policy)
            #expect(model.protection == policy)
            // A list that got shorter during the wait is not an error either.
            let again = Task { await model.savePreferences() }
            await Task.yield()
            model.profiles.removeAll()
            await again.value
            #expect(model.operationMessage == nil)
            await TunnelListSupport.finish(model, runner)
        }

        // MARK: #38

        @Test
        func `a failed deletion keeps the item and names the reason`() async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home"])
            let home = model.profiles[0].id
            fake.faults.arm("remove", error: TunnelError.backendUnavailable)
            await model.deleteProfiles(ids: [home])
            #expect(model.profiles.map(\.id) == [home])
            let message = try #require(model.operationMessage)
            #expect(message.contains("“Home” could not be deleted:"))
            #expect(message.hasSuffix("It is still in the list."))
            await TunnelListSupport.finish(model, runner)
        }

        @Test
        func `deleting the selected tunnel selects a remaining one`() async throws {
            let (model, _, runner) = try await TunnelListSupport.rig(["Home", "Office"])
            let home = model.profiles[0].id, office = model.profiles[1].id
            model.selectedProfileID = home
            await model.deleteProfiles(ids: [home])
            #expect(model.profiles.map(\.id) == [office])
            #expect(model.selectedProfileID == office)
            await TunnelListSupport.finish(model, runner)
        }
    }

    /// #198: the running tunnel changes after the person was asked to turn one off.
    @MainActor
    private extension IOSAddActivateTests {
        /// The system reports `id` as on, as after a start in Settings or by on-demand.
        private func reportRunning(_ id: UUID, _ model: AppModel, _ fake: FakeTunnelBackend) async throws {
            var status = TunnelStatus.idle
            status.phase = .active(Generation(rawValue: 9))
            status.protection = .protected
            status.activeProfileID = id
            fake.publish(status)
            try await TunnelListSupport.until { model.isTunnelOn(id) }
        }

        private func names(_ model: AppModel, _ name: String) -> Int {
            model.profiles.count { $0.name == name }
        }

        @Test(arguments: [false, true])
        func `another tunnel that came up before the confirmation is asked about by name`(agrees: Bool) async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home", "Work"])
            let home = model.profiles[0].id, work = model.profiles[1].id
            await model.setTunnel(home, on: true)
            try await TunnelListSupport.until { model.isTunnelOn(home) }
            try queueReview(model, name: "Office", connect: true)
            #expect(model.switchRequest == IOSSwitchRequest(runningName: "Home", incomingName: "Office", runningID: home))
            try await reportRunning(work, model, fake)
            await model.confirmSwitch()
            // The agreement was about Home: nothing is saved, stopped or started for it.
            #expect(model.switchRequest == IOSSwitchRequest(runningName: "Work", incomingName: "Office", runningID: work))
            #expect(names(model, "Office") == 0 && !model.isBusy)
            #expect(calls(fake) == [.start(home, transport: nil)])
            if agrees {
                await model.confirmSwitch()
                let office = try #require(model.profiles.first { $0.name == "Office" }).id
                #expect(names(model, "Office") == 1)
                #expect(calls(fake) == [.start(home, transport: nil), .stop(work), .start(office, transport: nil)])
            } else {
                model.cancelSwitch()
                #expect(names(model, "Office") == 0)
                #expect(try await model.store.list().contains { $0.name == "Office" } == false)
                #expect(model.isTunnelOn(work))
                #expect(calls(fake) == [.start(home, transport: nil)])
            }
            #expect(model.switchRequest == nil)
            await TunnelListSupport.finish(model, runner)
        }

        @Test(arguments: [false, true], [false, true])
        func `another tunnel that came up during the save is asked about before the switch`(homeRan: Bool, agrees: Bool) async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home", "Work"])
            let home = model.profiles[0].id, work = model.profiles[1].id
            if homeRan {
                await model.setTunnel(home, on: true)
                try await TunnelListSupport.until { model.isTunnelOn(home) }
            }
            let before = calls(fake)
            let gate = InstallGate(fake: fake)
            model.installProfile = { try await gate.install($0) }
            try queueReview(model, name: "Office", connect: true)
            #expect((model.switchRequest != nil) == homeRan)
            let confirmation = homeRan ? Task { await model.confirmSwitch() } : nil
            try await TunnelListSupport.eventually { await gate.waiting == 1 }
            try await reportRunning(work, model, fake)
            await gate.release()
            await confirmation?.value
            try await TunnelListSupport.until { model.switchRequest != nil && !model.isBusy }
            // Office is saved, so only its start is left to agree to.
            #expect(model.switchRequest == IOSSwitchRequest(
                runningName: "Work", incomingName: "Office", savesIncoming: false, runningID: work,
            ))
            #expect(model.importOutcome?.start == .notStarted(connection: "“Work” is still connected."), "nothing is starting yet")
            let office = try #require(model.profiles.first { $0.name == "Office" }).id
            #expect(calls(fake) == before)
            if agrees {
                await model.confirmSwitch()
                #expect(calls(fake) == before + [.stop(work), .start(office, transport: nil)])
                #expect(model.importOutcome?.previousName == "Work")
            } else {
                model.cancelSwitch()
                #expect(calls(fake) == before)
                #expect(model.isTunnelOn(work))
                #expect(model.importOutcome?.start == .notStarted(connection: "“Work” is still connected."))
            }
            #expect(names(model, "Office") == 1)
            #expect(try await model.store.list().count { $0.name == "Office" } == 1)
            #expect(model.switchRequest == nil)
            await TunnelListSupport.finish(model, runner)
        }

        /// The alert is shown again only for a question that differs from the one just answered.
        @Test
        func `a running tunnel with the same name is a question of its own`() async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home", "Home"])
            let first = model.profiles[0].id, second = model.profiles[1].id
            await model.setTunnel(first, on: true)
            try await TunnelListSupport.until { model.isTunnelOn(first) }
            try queueReview(model, name: "Office", connect: true)
            let asked = try #require(model.switchRequest)
            try await reportRunning(second, model, fake)
            await model.confirmSwitch()
            let again = try #require(model.switchRequest)
            #expect(again != asked && again.title == asked.title && again.message == asked.message)
            model.cancelSwitch()
            await TunnelListSupport.finish(model, runner)
        }

        @Test(arguments: [false, true])
        func `a saved tunnel turned on in Settings while the question is open is followed, not declined`(agrees: Bool) async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Work"])
            let work = model.profiles[0].id
            let gate = InstallGate(fake: fake)
            model.installProfile = { try await gate.install($0) }
            try queueReview(model, name: "Office", connect: true)
            try await TunnelListSupport.eventually { await gate.waiting == 1 }
            try await reportRunning(work, model, fake)
            await gate.release()
            try await TunnelListSupport.until { model.switchRequest != nil && !model.isBusy }
            let office = try #require(model.profiles.first { $0.name == "Office" }).id
            try await reportRunning(office, model, fake)
            if agrees { await model.confirmSwitch() } else { model.cancelSwitch() }
            #expect(model.importOutcome?.start == .connecting)
            #expect(model.importOutcome?.isUp == true)
            #expect(model.switchRequest == nil)
            #expect(calls(fake).isEmpty)
            await TunnelListSupport.finish(model, runner)
        }
    }
#endif
