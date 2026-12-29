// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    import WGEXProfileStore
    import WGEXTesting
    @testable import WGEXUI

    internal nonisolated struct UninstallGrant: SecureInstallGrant {
        internal let externalForm = Data([0xA5, 0x5A])
    }

    /// Holds the first preference write before it reaches `MacPersistence`, so a test can remove the app data under it.
    @MainActor
    internal final class PreferenceGate {
        private var held: CheckedContinuation<Void, Never>?
        private var arrival: CheckedContinuation<Void, Never>?
        private var arrived = false

        internal func enter() async {
            guard !arrived else { return }
            arrived = true
            arrival?.resume()
            arrival = nil
            await withCheckedContinuation { held = $0 }
        }

        internal func waitForWrite() async {
            guard !arrived else { return }
            await withCheckedContinuation { arrival = $0 }
        }

        internal func release() {
            held?.resume()
            held = nil
        }
    }

    /// One uninstall through the production composition, with stub daemon, service operations and stores.
    @MainActor
    internal struct UninstallRig {
        internal let log: UninstallLog
        internal let daemon: UninstallDaemon
        internal let model: MacShellModel
        internal let app: MacAppModel
        internal let root: URL
        internal let secrets: InMemorySecretStore
        internal let profile: TunnelProfile
        internal let persistence: MacPersistence
        internal let daemonService: ServiceStub

        /// Stops what `start()` began and removes the scratch folder, which a purge may already have done.
        internal func tearDown() {
            app.stopObserving()
            try? FileManager.default.removeItem(at: root)
        }

        internal var uninstall: MacUninstall {
            model.uninstall
        }

        internal func keyExists() async throws -> Bool {
            try await secrets.exists(SecretID(profileID: profile.id, kind: .privateKey, id: Self.keyID(profile)))
        }

        internal static func keyID(_ profile: TunnelProfile) -> UUID {
            guard case let .daemonStore(id) = profile.secrets.privateKey else { return UUID() }
            return id
        }

        internal func profilesOnDisk() async throws -> [UUID] {
            try await ProfileStore(container: root).list().map(\.id)
        }

        internal static func make(
            daemonFailures: [DaemonError] = [],
            held: UninstallProgress? = nil,
            daemonServiceState: ServiceState = .enabled,
            daemonServiceFailures: Int = 0,
            daemonOutlives: Bool = false,
            loginItemFailures: Int = 0,
            loginItemState: ServiceState = .enabled,
            keychainFailures: Int = 0,
            permitted: Bool = true,
            authorise: Bool = true,
            preferenceGate: PreferenceGate? = nil,
            memory: MacUninstallMemory = MacUninstallMemory(),
            resumeRequests: @escaping () -> Void = {},
        ) async throws -> Self {
            let log = UninstallLog()
            let root = MacWorkflowTests.scratch()
            var built = false
            defer { if !built { try? FileManager.default.removeItem(at: root) } }
            let persistence = MacPersistence(container: root, simulated: false)
            let secrets = InMemorySecretStore()
            let repository = MacProfileRepository(container: root, store: persistence.store, secrets: secrets)
            let parsed = try EditorFixtures.parsed()
            let profile = try await repository.save(parsed.profile, secrets: parsed.secrets, previous: nil)
            try await persistence.save(MacPreferences())
            let daemonService = ServiceStub("daemonService", log: log, state: daemonServiceState, failures: daemonServiceFailures)
            let daemon = UninstallDaemon(log: log, service: daemonService, failures: daemonFailures, held: held, outlives: daemonOutlives)
            let client = DaemonClient(transport: daemon, clientVersion: "1", clientBuild: 10)
            let loginItem = ServiceStub("loginItem", log: log, state: loginItemState, failures: loginItemFailures)
            let keychainFailures = Countdown(keychainFailures)
            let steps = MacUninstallComposition.steps(
                client: client, permitted: permitted,
                authorize: { [log] in
                    log.append("authorise")
                    guard authorise else { throw StubFailure() }
                    return UninstallGrant()
                },
                daemonService: daemonService.controller(guarded: !permitted),
                loginItem: loginItem.controller(guarded: !permitted),
                repository: repository,
                persistence: persistence,
                removeKeychainItems: { [log] in
                    log.append("keychain.deleteAll")
                    if keychainFailures.take() {
                        throw SecretStoreError.locked
                    }
                },
                removePreferences: { [log] in log.append("defaults.remove") },
                quit: { [log] in log.append("quit") },
                memory: memory,
                resumeRequests: resumeRequests,
                removalWait: MacIdleWait(attempts: 2) {},
            )
            let model = makeModel(
                steps: steps, profile: profile, permitted: permitted, persistence: persistence, gate: preferenceGate,
            )
            let app = MacAppModel(composition: MacAppComposition(
                persistence: persistence, secretStore: secrets, daemon: nil, shell: model, repository: repository,
            ), preferencesLoader: nil, applyDockPolicy: { _ in })
            built = true
            return Self(
                log: log, daemon: daemon, model: model, app: app, root: root, secrets: secrets, profile: profile,
                persistence: persistence, daemonService: daemonService,
            )
        }

        /// The shell with the production preference writer, optionally held by `gate` before it reaches the disk.
        private static func makeModel(
            steps: MacUninstallSteps, profile: TunnelProfile, permitted: Bool, persistence: MacPersistence, gate: PreferenceGate?,
        ) -> MacShellModel {
            MacShellModel(
                dependencies: MacShellDependencies(
                    backend: FakeTunnelBackend(), service: FakeServiceController(initial: .enabled), simulated: false,
                    hostGuarded: !permitted, operations: MacShellOperations(
                        errorCopy: MacAppErrorCopy.resolve,
                        savePreferences: { preferences in
                            await gate?.enter()
                            try await persistence.save(preferences)
                        },
                        uninstall: steps,
                    ),
                ),
                profiles: [profile],
            )
        }
    }
#endif
