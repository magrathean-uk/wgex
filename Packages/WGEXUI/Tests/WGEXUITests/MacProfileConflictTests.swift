// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXDaemonProtocol
    import WGEXProfileStore
    import WGEXUI

    @MainActor
    private struct MacProfileConflictTests {
        @Test(arguments: [TunnelError.revisionConflict, .busy])
        func `save rollback never reinstalls a profile after revision conflict`(_ failure: TunnelError) async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let store = ProfileStore(container: root)
            let secrets = InMemorySecretStore()
            let parsed = try EditorFixtures.parsed()
            let initial = MacProfileRepository(container: root, store: store, secrets: secrets)
            let previous = try await initial.save(parsed.profile, secrets: parsed.secrets, previous: nil)
            var installedNames: [String] = []
            let repository = MacProfileRepository(container: root, store: store, secrets: secrets, installProfile: {
                installedNames.append($0.name)
                throw failure
            })
            var edited = parsed.profile
            edited.name = "Stale edit"
            await #expect(throws: failure) { try await repository.save(edited, secrets: parsed.secrets, previous: previous) }
            #expect(installedNames == (failure == .revisionConflict ? [edited.name] : [edited.name, previous.name]))
            #expect(try await store.load(previous.id) == previous)
        }

        /// Another copy of WGEX, or an earlier save, wrote the tunnel after this window read it.
        @Test func `a save never replaces a document its caller has not seen`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([("Home.conf", RoundTripKit.config(seed: 1))])
            await rig.addAll()
            let shown = try #require(rig.app.shell.profiles.first)
            var newer = shown
            newer.interface.mtu = 1280
            try await rig.app.profileStore.save(newer)
            var edit = shown
            edit.name = "Stale edit"
            await #expect(throws: TunnelError.revisionConflict) {
                try await rig.app.saveEditor(edit, secrets: rig.app.storedSecrets(shown))
            }
            #expect(try await rig.app.profileStore.load(shown.id) == newer)

            // Edit… opens on the stored tunnel, as the message says, and from there it can be saved.
            rig.app.shell.selectByAction(shown.id)
            rig.app.openEditor()
            for _ in 0 ..< 200 where rig.app.editor == nil { try await Task.sleep(for: .milliseconds(10)) }
            let editor = try #require(rig.app.editor)
            #expect(rig.app.shell.profiles == [newer])
            editor.draft.name = "Reviewed"
            try await editor.save(using: rig.app.saveEditor)
            let stored = try await rig.app.profileStore.load(shown.id)
            #expect(stored.name == "Reviewed" && stored.interface.mtu == 1280)
        }

        private func openEditor(_ rig: MacRig, on profile: TunnelProfile) async throws -> ProfileEditorModel {
            rig.app.shell.selectByAction(profile.id)
            rig.app.openEditor()
            for _ in 0 ..< 200 where rig.app.editor == nil { try await Task.sleep(for: .milliseconds(10)) }
            return try #require(rig.app.editor)
        }

        /// #217: returning to the app reloads the list, so the list alone no longer tells which version the editor shows.
        @Test func `a reload while the editor is open does not hide a newer document from its save`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([("Home.conf", RoundTripKit.config(seed: 1))])
            await rig.addAll()
            var shown = try #require(rig.app.shell.profiles.first)
            shown.interface.mtu = 1400
            try await rig.app.profileStore.save(shown)
            await rig.app.applicationActivated()
            #expect(rig.app.shell.profiles == [shown])

            let editor = try await openEditor(rig, on: shown)
            var newer = shown
            newer.interface.mtu = 1280
            try await rig.app.profileStore.save(newer)
            await rig.app.applicationActivated()
            #expect(rig.app.shell.profiles == [newer])

            editor.draft.name = "Renamed"
            await #expect(throws: TunnelError.revisionConflict) { try await editor.save(using: rig.app.saveEditor) }
            #expect(try await rig.app.profileStore.load(shown.id) == newer)
            #expect(rig.app.editor === editor && editor.isDirty)

            // Opened again, the editor shows the newer document and the rename keeps it.
            rig.app.closeEditor()
            let reopened = try await openEditor(rig, on: shown)
            reopened.draft.name = "Renamed"
            try await reopened.save(using: rig.app.saveEditor)
            let stored = try await rig.app.profileStore.load(shown.id)
            #expect(stored.name == "Renamed" && stored.interface.mtu == 1280)
        }

        @Test(arguments: [false, true])
        func `an ordinary save and a kill switch saved behind the editor are no conflict`(killSwitchChanged: Bool) async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([("Home.conf", RoundTripKit.config(seed: 1))])
            await rig.addAll()
            let shown = try #require(rig.app.shell.profiles.first)
            let editor = try await openEditor(rig, on: shown)
            if killSwitchChanged {
                var blocking = shown
                blocking.protection.killSwitch.toggle()
                try await rig.app.saveProtection(blocking)
            }
            editor.draft.name = "Renamed"
            try await editor.save(using: rig.app.saveEditor)
            let stored = try await rig.app.profileStore.load(shown.id)
            #expect(stored.name == "Renamed")
            #expect(stored.protection.killSwitch == (killSwitchChanged ? !shown.protection.killSwitch : shown.protection.killSwitch))
            #expect(rig.app.editor == nil)
        }

        @Test func `a tunnel whose document is gone is saved again with its key`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let store = ProfileStore(container: root)
            let secrets = InMemorySecretStore()
            let parsed = try EditorFixtures.parsed()
            let repository = MacProfileRepository(container: root, store: store, secrets: secrets)
            let previous = try await repository.save(parsed.profile, secrets: parsed.secrets, previous: nil)
            try await store.delete(previous.id)
            let saved = try await repository.save(parsed.profile, secrets: parsed.secrets, previous: previous)
            #expect(try await store.load(previous.id) == saved)
            guard case let .daemonStore(id) = saved.secrets.privateKey else { Issue.record("Expected stored key"); return }
            #expect(try await secrets.exists(SecretID(profileID: saved.id, kind: .privateKey, id: id)))
        }
    }
#endif
