// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// What an editor save leaves behind, with the app's own startup controller and hook operations over a recording service: a
    /// refused startup option undoes the whole edit, an exclusion edit reaches the running tunnel, and hooks that were turned
    /// off do not run in the restart.
    @MainActor
    @Suite("Mac editor save outcome", .timeLimit(.minutes(1)))
    private struct MacEditorSaveOutcomeTests {
        private final class Service {
            var installed: [UUID: TunnelProfile] = [:]
            var refusesStartup = false
            var refusesRevocation = false
            var loginItem = false
            /// Hook requests, each with the tunnel calls made before it.
            var hookCalls: [(String, [FakeTunnelBackend.Call])] = []
        }

        private struct Rig {
            let root: URL
            let app: MacAppModel
            let backend: FakeTunnelBackend
            let service: Service
        }

        private func rig() -> Rig {
            let root = MacWorkflowTests.scratch()
            let persistence = MacPersistence(container: root, simulated: true)
            let secrets = InMemorySecretStore()
            let backend = FakeTunnelBackend()
            let service = Service()
            let startup = MacStartupController(
                saveDaemon: { profile, option in
                    service.installed[profile.id] = profile
                    if service.refusesStartup, option != .off { throw TunnelError.permissionDenied }
                },
                setLoginItem: { service.loginItem = $0 },
                saveDocument: { try await persistence.store.save($0) }, loadProfiles: { try await persistence.store.list() },
            )
            let hooks = MacHookOperations(
                grant: { _ in service.hookCalls.append(("grant", backend.calls)) },
                revoke: { _ in
                    service.hookCalls.append(("revoke", backend.calls))
                    if service.refusesRevocation { throw TunnelError.backendUnavailable }
                },
            )
            let fake = FakeServiceController(initial: .enabled)
            let operations = MacShellOperations(saveStartup: { try await startup.save($0, option: $1) }).adding(hooks: hooks)
            let shell = MacShellModel(
                dependencies: MacShellDependencies(backend: backend, service: fake, simulated: true, operations: operations),
                status: .idle,
            )
            let repository = MacProfileRepository(
                container: root, store: persistence.store, secrets: secrets,
                installProfile: { service.installed[$0.id] = $0 },
                removeProfile: { id, _ in service.installed[id] = nil },
            )
            let app = MacAppModel(composition: MacAppComposition(
                persistence: persistence, secretStore: secrets, daemon: nil, shell: shell, repository: repository, fakeService: fake,
            ), preferencesLoader: nil, applyDockPolicy: { _ in })
            return Rig(root: root, app: app, backend: backend, service: service)
        }

        /// Saves a fixture as the only tunnel; `change` adjusts it before the save.
        private func saved(_ rig: Rig, change: (inout TunnelProfile) throws -> Void = { _ in }) async throws -> TunnelProfile {
            let parsed = try EditorFixtures.parsed()
            var profile = parsed.profile
            try change(&profile)
            let saved = try await rig.app.repository.save(profile, secrets: parsed.secrets, previous: nil)
            rig.app.shell.profiles = [saved]
            rig.app.shell.selectedProfileID = saved.id
            return saved
        }

        private func run(_ rig: Rig, _ profile: TunnelProfile) {
            rig.app.shell.receive(MacActiveEditRig.status(active: profile.id), at: Date())
        }

        private func editor(_ rig: Rig, _ profile: TunnelProfile) async throws -> ProfileEditorModel {
            let stored = try await rig.app.storedSecrets(profile)
            return try ProfileEditorModel(profile: profile, secrets: stored)
        }

        // MARK: A refused startup option

        @Test func `an edit refused for its startup option leaves the stored tunnel as it was`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await saved(rig)
            let editor = try await editor(rig, original)
            editor.draft.dns = "10.9.9.9"
            editor.draft.macOptions.autoConnectAtLogin = true
            rig.service.refusesStartup = true
            await #expect(throws: TunnelError.permissionDenied) { try await editor.save(using: rig.app.saveEditor) }
            #expect(try await rig.app.profileStore.load(original.id) == original)
            #expect(rig.app.shell.profiles == [original])
            #expect(rig.service.installed[original.id]?.interface.dns == original.interface.dns)
            #expect(!rig.service.loginItem)
            #expect(try rig.app.repository.pendingRepairs().isEmpty)

            // Accepted, the same edit is stored whole.
            rig.service.refusesStartup = false
            try await editor.save(using: rig.app.saveEditor)
            let stored = try await rig.app.profileStore.load(original.id)
            #expect(stored.interface.dns.map(\.stringRepresentation) == ["10.9.9.9"])
            #expect(stored.macOptions.autoConnectAtLogin)
        }

        @Test func `a new tunnel refused for its startup option is neither stored nor registered`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let editor = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
            editor.draft.macOptions.autoConnectAtLogin = true
            rig.service.refusesStartup = true
            await #expect(throws: TunnelError.permissionDenied) { try await editor.save(using: rig.app.saveEditor) }
            #expect(try await rig.app.profileStore.list().isEmpty)
            #expect(rig.app.shell.profiles.isEmpty)
            #expect(rig.service.installed.isEmpty)
            #expect(try rig.app.repository.pendingRepairs().isEmpty)
        }

        @Test func `an editor open while the app turned startup off can still save`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await saved(rig) { $0.macOptions = MacStartupOption.boot.profileOptions }
            let editor = try await editor(rig, original)
            rig.app.editor = editor
            editor.draft.dns = "10.9.9.9"
            // What the app does when another tunnel starts before login by now.
            var off = original
            off.macOptions = MacStartupOption.off.profileOptions
            try await rig.app.profileStore.save(off)
            rig.app.shell.reportStartBeforeLoginTurnedOff(original)
            try await editor.save(using: rig.app.saveEditor)
            let stored = try await rig.app.profileStore.load(original.id)
            #expect(stored.interface.dns.map(\.stringRepresentation) == ["10.9.9.9"])
            #expect(stored.macOptions == MacStartupOption.off.profileOptions)
        }

        // MARK: Exclusions of a running tunnel

        @Test(arguments: [true, false])
        func `adding or removing an exclusion restarts the running tunnel`(adding: Bool) async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await saved(rig) { profile in
                if !adding { profile.exclusions = try TunnelExclusions(entries: ["192.0.2.0/24"]) }
            }
            run(rig, original)
            let editor = try await editor(rig, original)
            editor.draft.exclusions = adding ? ["192.0.2.0/24"] : []
            try await editor.save(using: rig.app.saveEditor)
            #expect(try await rig.app.profileStore.load(original.id).exclusions.isEmpty == !adding)
            #expect(rig.backend.calls == [.install(original.id), .start(original.id, transport: nil)])
        }

        // MARK: Hooks

        private func withHook(_ profile: inout TunnelProfile) {
            profile.hooks = [HookLine(
                phase: .postUp, text: "true", classification: HookClassification(category: .notConvertible),
            )]
        }

        @Test func `hooks turned off in an edit are withdrawn before the tunnel restarts`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await saved(rig) { withHook(&$0) }
            run(rig, original)
            let editor = try await editor(rig, original)
            rig.app.editor = editor
            editor.draft.dns = "10.9.9.9"
            editor.hooksRevokeRequested = true
            try await editor.save(using: rig.app.saveEditor)
            #expect(rig.service.hookCalls.map(\.0) == ["revoke"])
            #expect(rig.service.hookCalls.first?.1 == [.install(original.id)], "after the service took the edit, before the restart")
            #expect(rig.backend.calls == [.install(original.id), .start(original.id, transport: nil)])
        }

        @Test func `a withdrawal the service refuses keeps the tunnel running as it was`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await saved(rig) { withHook(&$0) }
            run(rig, original)
            let editor = try await editor(rig, original)
            rig.app.editor = editor
            editor.draft.dns = "10.9.9.9"
            editor.hooksRevokeRequested = true
            rig.service.refusesRevocation = true
            await #expect(throws: TunnelError.backendUnavailable) { try await editor.save(using: rig.app.saveEditor) }
            #expect(!rig.backend.calls.contains(where: MacActiveEditRig.tunnelCalls))
            #expect(try await rig.app.profileStore.load(original.id) == original)
        }

        @Test func `a withdrawal the service refuses also undoes the edit of a tunnel that is not running`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await saved(rig) { withHook(&$0) }
            let editor = try await editor(rig, original)
            rig.app.editor = editor
            editor.draft.name = "Renamed"
            editor.hooksRevokeRequested = true
            rig.service.refusesRevocation = true
            await #expect(throws: TunnelError.backendUnavailable) { try await editor.save(using: rig.app.saveEditor) }
            #expect(try await rig.app.profileStore.load(original.id) == original)
            #expect(rig.app.editor === editor, "the editor stays open, so the person can try again")
            #expect(rig.backend.calls.isEmpty)
        }

        @Test func `hooks allowed in an edit are granted before the tunnel restarts`() async throws {
            let rig = rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await saved(rig) { withHook(&$0) }
            run(rig, original)
            let editor = try await editor(rig, original)
            rig.app.editor = editor
            editor.draft.dns = "10.9.9.9"
            editor.hookChoice = .runAnyway
            try await editor.save(using: rig.app.saveEditor)
            #expect(rig.service.hookCalls.map(\.0) == ["grant"])
            #expect(rig.service.hookCalls.first?.1.contains(where: MacActiveEditRig.tunnelCalls) == false)
            #expect(rig.backend.calls == [.install(original.id), .start(original.id, transport: nil)])
        }
    }
#endif
