// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Synchronization
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// M05-T05: an edit or replacement of the running profile keeps on-demand armed across its restart (the official app's
    /// `modify` keeps on-demand), and a superseded key that cannot be deleted once the save has committed never fails the save.
    @MainActor
    @Suite("M05-T05 active edit, on-demand and retirement", .timeLimit(.minutes(1)))
    private struct MacActiveEditOnDemandTests {
        // MARK: On-demand

        @Test func `an edit of the armed running profile restarts it and arms it again`() async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved(armed: true)
            let editor = try await rig.editor(original)
            editor.draft.dns = "10.9.9.9"
            try await editor.save(using: rig.app.saveEditor)
            let restart: [FakeTunnelBackend.Call] = [.install(original.id), .start(original.id, transport: nil)]
            #expect(rig.backend.calls == restart)
            // The start disarmed it on the daemon; the arm follows the start, once.
            #expect(rig.startups.arms.map(\.0) == [original.id])
            #expect(rig.startups.arms.first?.1 == restart)
            #expect(try await rig.app.profileStore.load(original.id).onDemand == MacActiveEditRig.rule)
        }

        @Test(arguments: [true, false]) func `deactivate during an edit restart does not rearm on demand`(menu: Bool) async throws {
            let clock = FakeClock()
            let rig = MacActiveEditRig(clock: clock)
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved(armed: true)
            try await rig.backend.install(original)
            rig.backend.scriptStart([
                .init(phase: .preparing(Generation(rawValue: 5)), protection: .blocked, delay: .milliseconds(400)),
                .init(phase: .active(Generation(rawValue: 5)), protection: .protected),
            ])
            let restart = Task { await rig.app.shell.restartRunningTunnel(original, rearming: true) }
            // The restart is held in its scripted delay until the clock moves.
            for _ in 0 ..< 5000 where clock.sleeperCount == 0 {
                try? await Task.sleep(for: .milliseconds(1))
            }
            guard clock.sleeperCount == 1 else {
                restart.cancel()
                await restart.value
                Issue.record("the restart never reached its delay")
                return
            }
            // Keep the stale armed report while the daemon is processing the restart.
            if menu { await rig.app.shell.toggleMenuTunnel(original.id) }
            else { await rig.app.shell.toggleConnection() }
            clock.advance(by: .milliseconds(400))
            await restart.value
            #expect(rig.startups.arms.isEmpty)
            #expect(rig.backend.calls.contains(.stop(original.id)))
        }

        @Test func `an edit that removes the rule of the armed running profile restarts it without arming`() async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved(armed: true)
            let editor = try await rig.editor(original)
            editor.draft.dns = "10.9.9.9"
            editor.draft.onDemandForm = MacOnDemandForm(policy: .off)
            try await editor.save(using: rig.app.saveEditor)
            #expect(rig.backend.calls == [.install(original.id), .start(original.id, transport: nil)])
            #expect(rig.startups.arms.isEmpty)
            #expect(try await rig.app.profileStore.load(original.id).onDemand == .off)
        }

        /// The service starts an armed tunnel, or one that starts before login, with the keys it holds.
        @Test(arguments: [true, false])
        func `replacing the keys of an idle tunnel sends them to a service that starts it by itself`(armed: Bool) async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved(armed: armed, options: armed ? .init() : MacStartupOption.boot.profileOptions)
            var idle = TunnelStatus.idle
            idle.onDemand = OnDemandStatus(armedProfileID: armed ? original.id : nil, network: .wifi, decision: .disconnect)
            rig.app.shell.receive(idle, at: Date())
            rig.app.shell.receiveConnection(.connected(daemonBuild: 1))
            try await rig.importReplacing(original, connect: false)?.value
            let stored = try await rig.app.profileStore.load(original.id)
            #expect(stored.secrets != original.secrets)
            #expect(rig.startups.arms.map(\.0) == (armed ? [original.id] : []))
            #expect(rig.startups.saved.map(\.0) == (armed ? [] : [original.id]))
            #expect(rig.startups.saved.map(\.1) == (armed ? [] : [.boot]))
            #expect(!rig.backend.calls.contains(.start(original.id, transport: nil)))
            if armed {
                // The service has to hold the replacement before it arms it.
                #expect(rig.startups.arms.first?.1.contains(.install(original.id)) == true)
                #expect(rig.backend.installedProfiles == [stored])
            }
        }

        @Test(arguments: [true, false])
        func `Add All sends the keys it replaced to a service that starts the tunnel by itself`(armed: Bool) async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved(armed: armed, options: armed ? .init() : MacStartupOption.boot.profileOptions)
            var idle = TunnelStatus.idle
            idle.onDemand = OnDemandStatus(armedProfileID: armed ? original.id : nil, network: .wifi, decision: .disconnect)
            rig.app.shell.receive(idle, at: Date())
            rig.app.shell.receiveConnection(.connected(daemonBuild: 1))
            let replacement = try ImportReviewModel(parsed: EditorFixtures.parsed("single-peer-full-tunnel"), existingProfiles: [original])
            replacement.setReplacing(true)
            let added = try ImportReviewModel(parsed: EditorFixtures.parsed("multi-peer-split"), existingProfiles: [original])
            added.name = "Office"
            rig.app.importReviews = [replacement, added]
            await rig.app.confirmAllImports()?.value
            #expect(rig.app.shell.profiles.count == 2)
            let stored = try await rig.app.profileStore.load(original.id)
            #expect(stored.secrets != original.secrets)
            #expect(rig.startups.arms.map(\.0) == (armed ? [original.id] : []))
            #expect(rig.startups.saved.map(\.0) == (armed ? [] : [original.id]))
            #expect(rig.startups.saved.map(\.1) == (armed ? [] : [.boot]))
            #expect(!rig.backend.calls.contains(where: MacActiveEditRig.tunnelCalls))
            if armed {
                #expect(rig.startups.arms.first?.1.contains(.install(original.id)) == true)
                #expect(rig.backend.installedProfiles.first { $0.id == original.id } == stored)
            }
        }

        // MARK: Retirement after the commit

        @Test func `a key that cannot be retired after the save commits still applies the edit`() async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved(fixture: "multi-peer-split")
            let editor = try await rig.editor(original)
            let peer = try #require(editor.draft.peers.first { $0.presharedReference != nil })
            editor.removePresharedKey(peerID: peer.id)
            rig.app.editor = editor
            try #require(rig.app.editor === editor)
            rig.secrets.refusesDeletion.withLock { $0 = true }
            try await editor.save(using: rig.app.saveEditor)
            let stored = try await rig.app.profileStore.load(original.id)
            #expect(stored.secrets.presharedKeys.count == original.secrets.presharedKeys.count - 1)
            #expect(rig.app.shell.profiles == [stored])
            #expect(rig.backend.calls == [.install(original.id), .start(original.id, transport: nil)])
            #expect(rig.app.editor == nil)
            #expect(!editor.isDirty)
            try await rig.expectRetiredLater(from: original, kept: stored)
        }

        @Test func `replacing the armed running profile keeps its rule and arms it again after the restart`() async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved(armed: true)
            try await rig.importReplacing(original, connect: false)?.value
            let stored = try await rig.app.profileStore.load(original.id)
            #expect(stored.peers != original.peers)
            #expect(stored.onDemand == MacActiveEditRig.rule)
            let restart: [FakeTunnelBackend.Call] = [.install(original.id), .start(original.id, transport: nil)]
            #expect(rig.backend.calls == restart)
            #expect(rig.startups.arms.map(\.0) == [original.id])
            #expect(rig.startups.arms.first?.1 == restart)
            #expect(rig.app.importErrorMessage == nil)
        }

        @Test func `a key that cannot be retired after a replacement commits still applies the replacement`() async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved(fixture: "multi-peer-split")
            rig.secrets.refusesDeletion.withLock { $0 = true }
            // A file without a pre-shared key: the profile's one is superseded.
            try await rig.importReplacing(original, connect: false, fixture: "ipv6-dual-stack")?.value
            let stored = try await rig.app.profileStore.load(original.id)
            #expect(stored.peers != original.peers)
            #expect(rig.app.shell.profiles == [stored])
            #expect(rig.backend.calls == [.install(original.id), .start(original.id, transport: nil)])
            #expect(rig.app.importErrorMessage == nil)
            try await rig.expectRetiredLater(from: original, kept: stored)
        }
    }
#endif
