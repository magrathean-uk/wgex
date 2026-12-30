// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// #431: preferences that cannot be read must not be taken for missing ones, or be replaced by the defaults shown meanwhile.
    @MainActor
    private struct MacPreferencesAccessTests {
        @Test func `a folder without permission holds saves back, and the stored preferences survive it`() async throws {
            let root = try RoundTripKit.scratch()
            defer { try? setMode(0o755, of: root); try? FileManager.default.removeItem(at: root) }
            var stored = MacPreferences()
            stored.onboardingComplete = true
            stored.openAtLogin = true
            stored.global.captiveWindowSeconds += 60
            try await MacPersistence(container: root, simulated: true).save(stored)
            let file = root.appendingPathComponent("mac-preferences.json")
            let bytes = try Data(contentsOf: file)

            let persistence = MacPersistence(container: root, simulated: true)
            try setMode(0, of: root)
            await #expect(throws: CocoaError.self) { try await persistence.load() }
            var chosen = MacPreferences()
            chosen.showDockIcon = true
            await #expect(throws: CocoaError.self) { try await persistence.save(chosen) }
            try setMode(0o755, of: root)
            #expect(try Data(contentsOf: file) == bytes)

            try await persistence.save(chosen)
            var expected = stored
            expected.showDockIcon = true
            #expect(try await MacPersistence(container: root, simulated: true).load() == expected)
        }

        @Test func `the app says that storage cannot be read, and takes the stored preferences up once it can`() async throws {
            let root = try RoundTripKit.scratch()
            defer { try? setMode(0o755, of: root); try? FileManager.default.removeItem(at: root) }
            var stored = MacPreferences()
            stored.onboardingComplete = true
            stored.openAtLogin = true
            try await MacPersistence(container: root, simulated: true).save(stored)
            let persistence = MacPersistence(container: root, simulated: true)
            let secrets = InMemorySecretStore()
            let service = FakeServiceController(initial: .enabled)
            let shell = MacShellModel(dependencies: MacShellDependencies(
                backend: FakeTunnelBackend(), service: service, simulated: false,
                operations: MacShellOperations(errorCopy: MacAppErrorCopy.resolve, savePreferences: { try await persistence.save($0) }),
            ), status: .idle)
            let repository = MacProfileRepository(container: root, store: persistence.store, secrets: secrets)
            let app = MacAppModel(composition: MacAppComposition(
                persistence: persistence, secretStore: secrets, daemon: nil, shell: shell, repository: repository, fakeService: service,
            ), preferencesLoader: nil, applyDockPolicy: { _ in })

            try setMode(0, of: root)
            await app.start()
            defer { app.stopObserving() }
            #expect(shell.operationMessage == MacErrorCopy(.store).message)
            shell.preferences.showDockIcon = true
            #expect(await !shell.savePreferences())
            try setMode(0o755, of: root)
            #expect(await shell.savePreferences())
            var expected = stored
            expected.showDockIcon = true
            #expect(shell.preferences == expected)
            #expect(try await persistence.load() == expected)
        }

        @Test func `a damaged preferences file is kept aside and does not hold later saves back`() async throws {
            let root = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let file = root.appendingPathComponent("mac-preferences.json")
            let damaged = Data("not preferences".utf8)
            try damaged.write(to: file)
            let persistence = MacPersistence(container: root, simulated: true)
            await #expect(throws: DecodingError.self) { try await persistence.load() }
            try await persistence.save(MacPreferences())
            #expect(try Data(contentsOf: file.appendingPathExtension("unreadable")) == damaged)
            #expect(try await persistence.load() == MacPreferences())
        }

        private func setMode(_ mode: Int, of url: URL) throws {
            try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
        }
    }
#endif
