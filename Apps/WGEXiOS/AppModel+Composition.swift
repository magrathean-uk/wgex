// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import SwiftUI
import WGEXAppComposition
import WGEXCore
import WGEXDiagnostics
import WGEXNEClient
import WGEXProfileStore
#if DEBUG || WGEX_LAB_BUILD
    import WGEXTesting
#endif

internal extension AppModel {
    static var isSimulator: Bool {
        #if targetEnvironment(simulator)
            true
        #else
            false
        #endif
    }

    static let simulatorUnavailableMessage = "VPN unavailable on the simulator."

    convenience init(
        arguments: [String] = ProcessInfo.processInfo.arguments,
        simulator: Bool = AppModel.isSimulator,
        environment: [String: String] = ProcessInfo.processInfo.environment,
        container: URL? = nil,
    ) {
        self.init(composition: IOSAppComposition(
            arguments: arguments, simulator: simulator, environment: environment, container: container,
        ))
    }

    static let fixtureBackendMessage = "Fixture backend. Status here is simulated and is not a live VPN result."
    static let configuredBackendMessage = "Network Extension backend. Status comes from the tunnel on this device."

    /// Names the composition in use: fixture, simulator without a backend, or the configured device client.
    var backendMessage: String {
        if usesFakeBackend {
            Self.fixtureBackendMessage
        } else if vpnUnavailableOnSimulator {
            Self.simulatorUnavailableMessage
        } else {
            Self.configuredBackendMessage
        }
    }
}

@MainActor
internal struct IOSAppComposition {
    internal let usesFakeBackend: Bool
    /// The real path on a simulator: Network Extension does not run there, so there is no backend and no VPN.
    internal let vpnUnavailableOnSimulator: Bool
    internal let appearanceOverride: ColorScheme?
    internal let backend: any TunnelBackend?
    internal let secrets: any SecretStore
    /// The real path seals keys to `.keychain(persistentRef)`; fake sessions retain SecretID references.
    internal let secretComposition: ProfileComposition
    /// The Keychain behind `secretComposition` on the real path (a fake in seam tests); nil for the fake backend, whose
    /// in-memory identity store keeps the unjournalled shared path. Only this path gets journalled transactions.
    internal let persistentKeychain: any PersistentReferenceSecretStore?
    internal let container: URL
    /// True on a device when the app group cannot be opened (an ad hoc or wrongly signed build). Nothing is then read or
    /// written, and the app shows a blocking page; only the simulator may use a temporary directory instead.
    internal let storageUnavailable: Bool
    /// The system's saved VPN configurations, beyond what the backend offers (SavedConfigurationAccess.swift).
    internal let savedConfiguration: SavedConfigurationAccess
    /// Deletes every WGEX Keychain item, for the first launch after an install; nil without a real Keychain.
    internal let wipeKeychain: (@Sendable () async throws -> Void)?
    /// Deletes every Keychain item stored for one tunnel, for a document that cannot be read; nil without a real Keychain.
    internal let purgeKeychain: (@Sendable (UUID) async throws -> Void)?
    internal let logFile: SharedLogFile
    #if DEBUG || WGEX_LAB_BUILD
        internal let scenario: FakeScenario?
    #endif
    #if DEBUG
        /// `-WGEXTerminateAfter <save point>` (DebugTermination.swift); nil without it. Not compiled into Release.
        internal var crashPoint: ((MobileProfileRepository.SavePoint) throws -> Void)?
    #else
        internal var crashPoint: ((MobileProfileRepository.SavePoint) throws -> Void)? {
            nil
        }
    #endif

    /// Fakes are used only when asked (`-WGEXFakeBackend`, or `WGEX_HOSTED_TESTS=1` for the hosted test host); every
    /// other launch composes the real Network Extension client and Keychain, on the simulator too.
    internal init(arguments: [String], simulator: Bool, environment: [String: String] = [:], container: URL?) {
        #if DEBUG || WGEX_LAB_BUILD
            let fake = arguments.contains("-WGEXFakeBackend") || environment["WGEX_HOSTED_TESTS"] == "1"
        #else
            let fake = false
        #endif
        #if DEBUG
            crashPoint = DebugTermination.hook(arguments: arguments)
        #endif
        let defaultURL = container == nil ? Self.defaultContainer(fake: fake, simulator: simulator, arguments: arguments) : nil
        let resolvedContainer = container ?? defaultURL ?? Self.unusableContainer
        storageUnavailable = container == nil && defaultURL == nil
        usesFakeBackend = fake
        vpnUnavailableOnSimulator = !fake && simulator
        self.container = resolvedContainer
        logFile = Self.makeLogFile(container: resolvedContainer)
        #if DEBUG || WGEX_LAB_BUILD
            appearanceOverride = Self.appearance(arguments: arguments, enabled: fake)
            if fake {
                let fixture = Self.fakeBackend(arguments: arguments)
                backend = fixture
                let memory = InMemorySecretStore()
                secrets = memory
                secretComposition = ProfileComposition(strategy: .identities(memory))
                persistentKeychain = nil
                savedConfiguration = Self.fixtureConfiguration(fixture)
                wipeKeychain = nil
                purgeKeychain = nil
                scenario = FakeScenario.parse(arguments: arguments)
                return
            }
            scenario = nil
        #else
            appearanceOverride = nil
        #endif
        let keychain = KeychainSecretStore()
        wipeKeychain = { try await keychain.deleteAll() }
        purgeKeychain = { try await keychain.deleteAll(of: $0) }
        let bridge = ProfileComposition(strategy: .persistentReferences(keychain))
        secrets = keychain
        secretComposition = bridge
        persistentKeychain = keychain
        if simulator {
            backend = nil
            savedConfiguration = .none
        } else {
            let purge = Self.purge(container: resolvedContainer, bridge: bridge)
            let client = NEManagerClient(system: NetworkExtensionManagerSystem(), platform: .iOS, purgeSecrets: purge)
            savedConfiguration = .over(client)
            backend = client
        }
    }

    /// The real path with injected seams, for tests that must not touch the Keychain or Network Extension.
    internal init(
        container: URL, keychain: any PersistentReferenceSecretStore, backend: any TunnelBackend?, simulator: Bool = false,
        savedConfiguration: SavedConfigurationAccess = .none, wipeKeychain: (@Sendable () async throws -> Void)? = nil,
        purgeKeychain: (@Sendable (UUID) async throws -> Void)? = nil,
    ) {
        storageUnavailable = false
        self.wipeKeychain = wipeKeychain
        self.purgeKeychain = purgeKeychain
        self.savedConfiguration = savedConfiguration
        usesFakeBackend = false
        vpnUnavailableOnSimulator = simulator
        appearanceOverride = nil
        self.backend = backend
        secrets = keychain
        secretComposition = ProfileComposition(strategy: .persistentReferences(keychain))
        persistentKeychain = keychain
        self.container = container
        logFile = Self.makeLogFile(container: container)
        #if DEBUG || WGEX_LAB_BUILD
            scenario = nil
        #endif
    }

    /// The journalled profile repository of the real path; nil for the fake backend.
    internal func repository(store: ProfileStore) -> MobileProfileRepository? {
        persistentKeychain.map {
            MobileProfileRepository(container: container, store: store, keychain: $0, crashPoint: crashPoint)
        }
    }

    private static func makeLogFile(container: URL) -> SharedLogFile {
        // Real App Group containers already exist; isolated test and fake containers may not yet have been created.
        try? FileManager.default.createDirectory(at: container, withIntermediateDirectories: true)
        return SharedLogFile(directory: container)
    }

    /// A path nothing can be written under, standing in for the container of a build that has none.
    private static let unusableContainer = URL(fileURLWithPath: "/dev/null/WGEX-storage-unavailable", isDirectory: true)

    /// The app group's container. On a device there is no other place: nil means this build cannot store tunnels.
    private static func defaultContainer(fake: Bool, simulator: Bool, arguments: [String]) -> URL? {
        #if DEBUG || WGEX_LAB_BUILD
            // `-WGEXFakeContainer <directory>` keeps the fake backend's stored tunnels and preferences across launches, so a UI
            // test can relaunch and find them. Without it every fake launch starts empty in its own temporary directory.
            if fake, let index = arguments.firstIndex(of: "-WGEXFakeContainer"), arguments.indices.contains(index + 1) {
                return URL(fileURLWithPath: arguments[index + 1], isDirectory: true)
            }
        #endif
        if fake {
            return FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-fake-\(UUID().uuidString)", isDirectory: true)
        }
        if let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: BuildIdentifiers.current.appGroup) {
            return group
        }
        // The simulator has no entitlements to check; a device without the app group never falls back to a temporary directory.
        return simulator ? FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-unavailable", isDirectory: true) : nil
    }

    /// The backend's secret purge: reads the profile (still stored when `remove` runs) and deletes its Keychain items.
    private static func purge(container: URL, bridge: ProfileComposition) -> @Sendable (UUID) async throws -> Void {
        let store = ProfileStore(container: container, admitsIncomplete: true)
        return { id in
            let profile: TunnelProfile
            do { profile = try await store.load(id) }
            catch ProfileStoreError.notFound { return }
            try await bridge.deleteSecrets(of: profile)
        }
    }

    #if DEBUG || WGEX_LAB_BUILD
        /// `-WGEXFakeHandshake` gives the fake a server that answers: its status names a handshake newer than any connection of the
        /// run, so a UI test sees what the app does after a first successful connection.
        private static func fakeBackend(arguments: [String]) -> FakeTunnelBackend {
            let fake = FakeTunnelBackend(capabilities: [.allowLAN])
            if arguments.contains("-WGEXFakeHandshake") {
                var status = TunnelStatus.idle
                status.health.lastHandshake = Date(timeIntervalSinceNow: 3600)
                fake.publish(status)
            }
            return fake
        }

        /// The fake has no saved configurations. A write answers, as the system would, whether a session is running that began
        /// before it, so that what follows a running session (the restart, Pause for Sign-In) works on the fake too.
        private static func fixtureConfiguration(_ fake: FakeTunnelBackend) -> SavedConfigurationAccess {
            var access = SavedConfigurationAccess.none
            access.write = { profile in
                let status = fake.currentStatus
                switch status.phase {
                case .idle, .failed: return false
                default: return status.activeProfileID.map { $0 == profile.id } ?? true
                }
            }
            return access
        }

        private static func appearance(arguments: [String], enabled: Bool) -> ColorScheme? {
            guard enabled, let index = arguments.firstIndex(of: "-WGEXAppearance"),
                  arguments.indices.contains(index + 1) else { return nil }
            switch arguments[index + 1] { case "light": return .light
            case "dark": return .dark
            default: return nil }
        }
    #endif
}
