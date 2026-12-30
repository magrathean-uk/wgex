// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// An app in a fresh scratch folder whose daemon registrations are recorded and can be made to fail. The caller removes `root`.
    @MainActor
    internal struct MacEmptyTunnelRig {
        @MainActor
        internal final class InstallLog {
            internal var ids: [UUID] = []
            internal var removals: [UUID] = []
            /// Removals that throw before one succeeds.
            internal var failingRemovals = 0
            /// Installations that throw (the daemon registers nothing) before one succeeds.
            internal var failingInstalls = 0
        }

        internal let root: URL
        internal let app: MacAppModel
        internal let backend: FakeTunnelBackend
        internal let installs: InstallLog

        internal static func make() -> MacEmptyTunnelRig {
            let root = MacWorkflowTests.scratch()
            let persistence = MacPersistence(container: root, simulated: true)
            let secrets = InMemorySecretStore()
            let backend = FakeTunnelBackend()
            let service = FakeServiceController(initial: .enabled)
            let shell = MacShellModel(
                dependencies: MacShellDependencies(backend: backend, service: service, simulated: true),
                status: .idle,
            )
            let installs = InstallLog()
            let repository = MacProfileRepository(container: root, store: persistence.store, secrets: secrets, installProfile: {
                if installs.failingInstalls > 0 {
                    installs.failingInstalls -= 1
                    throw TunnelError.backendUnavailable
                }
                installs.ids.append($0.id)
            }, removeProfile: { id, purge in
                #expect(purge)
                installs.removals.append(id)
                if installs.failingRemovals > 0 {
                    installs.failingRemovals -= 1
                    throw TunnelError.backendUnavailable
                }
            })
            let app = MacAppModel(composition: MacAppComposition(
                persistence: persistence, secretStore: secrets, daemon: nil, shell: shell, repository: repository, fakeService: service,
            ), preferencesLoader: nil, applyDockPolicy: { _ in })
            return MacEmptyTunnelRig(root: root, app: app, backend: backend, installs: installs)
        }
    }
#endif
