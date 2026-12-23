// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if DEBUG || WGEX_LAB_BUILD
    import Foundation
    import Synchronization
    import Testing
    @testable import WGEX
    import WGEXAppComposition
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// Keychain items outlive the app on iOS. The first launch after an install clears WGEX's own leftovers, only when nothing
    /// of WGEX's is stored, and a tunnel whose key is gone says so and never starts.
    @MainActor
    private struct IOSLeftoverKeyTests {
        private final class Launch: @unchecked Sendable {
            let marked = Mutex(false)
            let protectedData = Mutex(true)
            let wipes = Mutex(0)
            let wipeFails = Mutex(false)

            var marker: LaunchMarker {
                LaunchMarker(
                    isSet: { self.marked.withLock { $0 } }, set: { self.marked.withLock { $0 = true } },
                    protectedDataAvailable: { self.protectedData.withLock { $0 } },
                )
            }
        }

        private func model(_ root: URL, _ keychain: FakeKeychain, _ launch: Launch, backend: any TunnelBackend? = nil) -> AppModel {
            let model = AppModel(composition: IOSAppComposition(
                container: root, keychain: keychain, backend: backend, simulator: backend == nil,
                wipeKeychain: {
                    launch.wipes.withLock { $0 += 1 }
                    if launch.wipeFails.withLock({ $0 }) { throw TunnelError.backendUnavailable }
                },
            ))
            model.launchMarker = launch.marker
            return model
        }

        private func root() -> URL {
            FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-leftover-\(UUID().uuidString)", isDirectory: true)
        }

        @Test
        func `the first launch with an empty store removes the leftovers once, and a later launch never does`() async {
            let root = root()
            defer { try? FileManager.default.removeItem(at: root) }
            let launch = Launch(), keychain = FakeKeychain()
            await model(root, keychain, launch).loadStoredState()
            #expect(launch.wipes.withLock { $0 } == 1 && launch.marked.withLock { $0 })
            await model(root, keychain, launch).loadStoredState()
            #expect(launch.wipes.withLock { $0 } == 1)
        }

        @Test
        func `a wipe that fails leaves the marker unset and the next launch tries again`() async {
            let root = root()
            defer { try? FileManager.default.removeItem(at: root) }
            let launch = Launch(), keychain = FakeKeychain()
            launch.wipeFails.withLock { $0 = true }
            await model(root, keychain, launch).loadStoredState()
            #expect(launch.wipes.withLock { $0 } == 1 && !launch.marked.withLock { $0 })
            launch.wipeFails.withLock { $0 = false }
            await model(root, keychain, launch).loadStoredState()
            #expect(launch.wipes.withLock { $0 } == 2 && launch.marked.withLock { $0 })
        }

        @Test
        func `a store that cannot be read neither wipes nor sets the marker`() async throws {
            let root = root()
            defer { try? FileManager.default.removeItem(at: root) }
            let launch = Launch(), keychain = FakeKeychain()
            // A tunnel is stored, then the store becomes unreadable at the next launch.
            let marked = Launch()
            marked.marked.withLock { $0 = true }
            let first = model(root, keychain, marked)
            await first.loadStoredState()
            first.prepareFixture()
            await first.confirmImport()
            let items = keychain.count
            let profiles = root.appendingPathComponent("profiles", isDirectory: true)
            try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: profiles.path)
            defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: profiles.path) }
            let second = model(root, keychain, launch)
            await second.loadStoredState()
            #expect(launch.wipes.withLock { $0 } == 0 && !launch.marked.withLock { $0 } && keychain.count == items)
            #expect(second.profilesUnavailable != nil)
        }

        @Test
        func `locked protected data decides nothing and the next launch tries again`() async {
            let root = root()
            defer { try? FileManager.default.removeItem(at: root) }
            let launch = Launch(), keychain = FakeKeychain()
            launch.protectedData.withLock { $0 = false }
            await model(root, keychain, launch).loadStoredState()
            #expect(launch.wipes.withLock { $0 } == 0 && !launch.marked.withLock { $0 })
            launch.protectedData.withLock { $0 = true }
            await model(root, keychain, launch).loadStoredState()
            #expect(launch.wipes.withLock { $0 } == 1)
        }

        @Test
        func `a store that holds a tunnel keeps every item and is never swept later`() async {
            let root = root()
            defer { try? FileManager.default.removeItem(at: root) }
            let launch = Launch(), keychain = FakeKeychain()
            // An install from before the marker existed: tunnels stored, marker absent.
            let marked = Launch()
            marked.marked.withLock { $0 = true }
            let first = model(root, keychain, marked)
            await first.loadStoredState()
            first.prepareFixture()
            await first.confirmImport()
            let items = keychain.count
            #expect(items > 0)
            let upgraded = model(root, keychain, launch)
            await upgraded.loadStoredState()
            #expect(launch.wipes.withLock { $0 } == 0 && launch.marked.withLock { $0 } && keychain.count == items)
        }

        @Test
        func `a tunnel whose key item is gone is flagged and refuses to start`() async throws {
            let root = root()
            defer { try? FileManager.default.removeItem(at: root) }
            let keychain = FakeKeychain(), launch = Launch()
            launch.marked.withLock { $0 = true }
            let first = model(root, keychain, launch)
            await first.loadStoredState()
            first.prepareFixture()
            await first.confirmImport()
            let saved = try #require(first.profiles.first)
            guard case let .keychain(reference) = saved.secrets.privateKey else {
                Issue.record("the key should be a Keychain item")
                return
            }
            try await keychain.delete(persistentReference: reference)
            let fake = FakeTunnelBackend(capabilities: [])
            let second = model(root, keychain, launch, backend: fake)
            await second.loadStoredState()
            #expect(second.keyIsMissing(saved.id) && second.profiles.map(\.id) == [saved.id])
            await second.setTunnel(saved.id, on: true)
            #expect(second.operationMessage == PlatformStrings.keyMissing && second.operationMessageProfileID == saved.id)
            #expect(fake.calls.isEmpty)
        }
    }
#endif
