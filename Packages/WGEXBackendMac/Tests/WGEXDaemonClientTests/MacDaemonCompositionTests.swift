// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol
import WGEXProfileStore

/// Runs `onLoad` while a key is being read, once it is set: the time between the status read and the request that carries the key.
private actor InterruptingSecretStore: SecretStore {
    private let inner = InMemorySecretStore()
    private var onLoad: (@Sendable () async -> Void)?

    func interrupt(with action: @escaping @Sendable () async -> Void) {
        onLoad = action
    }

    func store(_ secret: consuming SecretBytes, for id: SecretID) async throws(SecretStoreError) {
        try await inner.store(secret, for: id)
    }

    func load(_ id: SecretID) async throws(SecretStoreError) -> SecretBytes {
        await onLoad?()
        return try await inner.load(id)
    }

    func delete(_ id: SecretID) async throws(SecretStoreError) {
        try await inner.delete(id)
    }

    func replace(_ id: SecretID, with secret: consuming SecretBytes) async throws(SecretStoreError) {
        try await inner.replace(id, with: secret)
    }

    func exists(_ id: SecretID) async throws(SecretStoreError) -> Bool {
        try await inner.exists(id)
    }
}

@Suite(.timeLimit(.minutes(1)))
private struct MacDaemonCompositionTests {
    private func composition(_ transport: any XPCTransport, permitted: Bool = true) -> MacDaemonComposition {
        MacDaemonComposition(
            transport: transport, clientVersion: "1.0", clientBuild: 10,
            secretStore: InMemorySecretStore(), systemOperationsPermitted: permitted,
        )
    }

    @Test
    func `app composition connects once replays hello and propagates status`() async throws {
        let (service, dispatcher, transport, _) = clientFixture()
        let app = composition(transport)
        var connections = await app.client.connectionStates().makeAsyncIterator()
        #expect(await connections.next() == .disconnected(lastError: nil))
        try await app.start(profiles: [])
        #expect(await connections.next() == .connecting)
        #expect(await connections.next() == .connected(daemonBuild: 10))
        #expect(try await app.refreshDaemon())
        #expect(await transport.connectionAttempts == 1)
        #expect(await transport.requests.prefix(3) == [
            .hello(clientVersion: "1.0", clientBuild: 10),
            .subscribeEvents(includeLogs: false),
            .status,
        ])
        var late = await app.client.connectionStates().makeAsyncIterator()
        #expect(await late.next() == .connected(daemonBuild: 10))
        var updates = app.client.statusUpdates().makeAsyncIterator()
        #expect(await updates.next()?.phase == .idle)
        var status = TunnelStatus.idle
        status.phase = .active(Generation(rawValue: 37))
        status.protection = .protected
        await dispatcher.publish(.status(status), profileID: service.id)
        #expect(await updates.next()?.phase == status.phase)
        #expect(try await app.secureInstall() == .verified)
        let requests = await transport.requests
        #expect(requests.suffix(2) == [.secureInstallStatus, .statusTelemetry])
        await app.client.disconnect()
        #expect(await connections.next() == .disconnected(lastError: nil))
    }

    @Test
    func `host guard refuses launch refresh settings and captive operations before XPC`() async {
        let (_, _, transport, _) = clientFixture()
        let app = composition(transport, permitted: false)
        await #expect(throws: ServiceError.hostGuard) { try await app.start(profiles: []) }
        await #expect(throws: ServiceError.hostGuard) { try await app.refreshDaemon() }
        await #expect(throws: ServiceError.hostGuard) { try await app.secureInstall() }
        await #expect(throws: ServiceError.hostGuard) { try await app.saveStartup(TunnelProfile(name: "Fixture"), options: .init()) }
        await #expect(throws: ServiceError.hostGuard) { try await app.openCaptiveWindow(seconds: 60) }
        await #expect(throws: ServiceError.hostGuard) { try await app.closeCaptiveWindow() }
        #expect(await transport.connectionAttempts == 0)
        #expect(await transport.requests.isEmpty)
    }

    @Test
    func `connection failures are safe categories and refresh can retry`() async throws {
        let (_, _, transport, _) = clientFixture()
        let app = composition(transport)
        await transport.failConnections(1)
        var states = await app.client.connectionStates().makeAsyncIterator()
        _ = await states.next()
        await #expect(throws: DaemonError.disconnected) { try await app.refreshDaemon() }
        #expect(await states.next() == .connecting)
        #expect(await states.next() == .disconnected(lastError: .unavailable))
        #expect(try await app.refreshDaemon())
        #expect(await states.next() == .connecting)
        #expect(await states.next() == .connected(daemonBuild: 10))
        await app.client.disconnect()
    }

    @Test
    func `app build is independent of the compatibility floor`() async throws {
        let (_, _, transport, _) = clientFixture()
        let app = MacDaemonComposition(
            transport: transport, clientVersion: "1.1", clientBuild: 11,
            secretStore: InMemorySecretStore(), systemOperationsPermitted: true,
        )
        var states = await app.client.connectionStates().makeAsyncIterator()
        _ = await states.next()
        #expect(try await app.refreshDaemon())
        #expect(await states.next() == .connecting)
        #expect(await states.next() == .connected(daemonBuild: 10))
        #expect(await transport.requests.count == 3)
        await app.client.disconnect()
    }

    @Test
    func `startup registers store accounts sends separate secrets and captive requests are acknowledged`() async throws {
        let (service, _, transport, _) = clientFixture()
        let store = InMemorySecretStore()
        let account = SecretID(profileID: service.id, kind: .privateKey)
        var fixture = Data(repeating: 0xA5, count: 32)
        try await store.store(SecretBytes(wiping: &fixture), for: account)
        var profile = TunnelProfile(id: service.id, name: "Fixture")
        profile.secrets.privateKey = .daemonStore(id: account.id)
        let app = MacDaemonComposition(
            transport: transport, clientVersion: "1.0", clientBuild: 10,
            secretStore: store, systemOperationsPermitted: true,
        )
        try await app.start(profiles: [profile])
        // A CLI-initiated start can now ask the app for the imported account.
        var callback = try await transport.askForSecrets(profile.id)
        #expect(!callback.isEmpty)
        callback.resetBytes(in: 0 ..< callback.count)
        try await app.saveStartup(profile, options: .init(startBeforeLogin: true))
        #expect(await transport.secretsObserved)
        #expect(await transport.requests.contains(.setStartBeforeLoginIntent(profileID: profile.id, enabled: true)))
        try await app.saveStartup(profile, options: .init(autoConnectAtLogin: true))
        #expect(await transport.requests.contains(.setStartBeforeLoginIntent(profileID: profile.id, enabled: false)))
        try await app.openCaptiveWindow(seconds: 125)
        try await app.closeCaptiveWindow()
        #expect(await transport.requests.suffix(2) == [.openCaptiveWindow(seconds: 125), .closeCaptiveWindow])
        await transport.override(.error(.secureInstallRequired))
        await #expect(throws: DaemonError.secureInstallRequired) { try await app.openCaptiveWindow(seconds: 60) }
        await app.client.disconnect()
    }

    @Test
    func `a tunnel installed again gets its start-up choice and its keys back`() async throws {
        let (service, _, transport, _) = clientFixture()
        let store = InMemorySecretStore()
        let account = SecretID(profileID: service.id, kind: .privateKey)
        var fixture = Data(repeating: 0xA5, count: 32)
        try await store.store(SecretBytes(wiping: &fixture), for: account)
        var profile = TunnelProfile(id: service.id, name: "Kept")
        profile.secrets.privateKey = .daemonStore(id: account.id)
        let app = MacDaemonComposition(
            transport: transport, clientVersion: "1.0", clientBuild: 10,
            secretStore: store, systemOperationsPermitted: true,
        )
        try await app.start(profiles: [profile])
        let connection = try #require(try await app.verifiedConnection())
        #expect(try await app.installMissing(profile, onConnection: connection))
        try await app.restoreAutomaticStart(profile, onConnection: connection)
        #expect(await !transport.secretsObserved, "a tunnel that never starts without the app sends no key")
        profile.macOptions.startBeforeLogin = true
        try await app.restoreAutomaticStart(profile, onConnection: connection)
        #expect(await transport.requests.last == .setStartBeforeLoginIntent(profileID: profile.id, enabled: true))
        #expect(await transport.secretsObserved)
        var status = TunnelStatus.idle
        status.onDemand = OnDemandStatus(armedProfileID: profile.id)
        await service.setStatus(status)
        profile.macOptions.startBeforeLogin = false
        try await app.restoreAutomaticStart(profile, onConnection: connection)
        #expect(await transport.requests.last == .armOnDemand(profileID: profile.id, hasSecrets: true))
        await app.client.disconnect()
    }

    /// A tunnel whose replaced registration was armed for on-demand: what a pass does after the install.
    private func armedAfterInstall(
        store: any SecretStore = InMemorySecretStore(),
    ) async throws -> (RecordingClientTransport, MacDaemonComposition, TunnelProfile, Int) {
        let (service, _, transport, _) = clientFixture()
        let account = SecretID(profileID: service.id, kind: .privateKey)
        var fixture = Data(repeating: 0xA5, count: 32)
        try await store.store(SecretBytes(wiping: &fixture), for: account)
        let app = MacDaemonComposition(
            transport: transport, clientVersion: "1.0", clientBuild: 10, secretStore: store, systemOperationsPermitted: true,
        )
        var status = TunnelStatus.idle
        status.onDemand = OnDemandStatus(armedProfileID: service.id)
        await service.setStatus(status)
        var profile = TunnelProfile(id: service.id, name: "Kept")
        profile.secrets.privateKey = .daemonStore(id: account.id)
        try await app.start(profiles: [profile])
        let connection = try #require(try await app.verifiedConnection())
        #expect(try await app.installMissing(profile, onConnection: connection))
        return (transport, app, profile, connection)
    }

    private func isAutomaticStart(_ request: Request) -> Bool {
        switch request {
        case .armOnDemand, .setStartBeforeLoginIntent: true
        default: false
        }
    }

    @Test(arguments: [Reply.error(.disconnected), .error(.recovering), .error(.busy), .ok])
    func `a status that cannot be read leaves the restoration unfinished, and the next pass arms the tunnel again`(
        _ reply: Reply,
    ) async throws {
        let (transport, app, profile, connection) = try await armedAfterInstall()
        await transport.queue([reply], for: .status)
        await #expect(throws: DaemonError.self) { try await app.restoreAutomaticStart(profile, onConnection: connection) }
        #expect(await !transport.requests.contains(where: isAutomaticStart))

        // The caller kept the tunnel as unfinished, so the next verified connection sends it again.
        try await app.refreshDaemon()
        let next = try #require(try await app.verifiedConnection())
        #expect(try await app.installMissing(profile, onConnection: next, replacing: true))
        try await app.restoreAutomaticStart(profile, onConnection: next)
        #expect(await transport.requests.last == .armOnDemand(profileID: profile.id, hasSecrets: true))
        await app.client.disconnect()
    }

    @Test
    func `a tunnel that is not armed, or a status of another user, needs no arming and is finished`() async throws {
        let (transport, app, profile, connection) = try await armedAfterInstall()
        await transport.queue([.status(.idle), .error(.notAuthorised(.notOwner))], for: .status)
        try await app.restoreAutomaticStart(profile, onConnection: connection)
        try await app.restoreAutomaticStart(profile, onConnection: connection)
        #expect(await !transport.requests.contains(where: isAutomaticStart))
        await app.client.disconnect()
    }

    @Test
    func `what follows the install is never sent on a connection that replaced the verified one`() async throws {
        var (transport, app, profile, connection) = try await armedAfterInstall()
        profile.macOptions.startBeforeLogin = true
        await transport.interrupt()
        try await app.refreshDaemon()
        let before = await transport.requests.count
        await #expect(throws: DaemonError.disconnected) {
            try await app.restoreAutomaticStart(profile, onConnection: connection)
        }
        await #expect(throws: DaemonError.disconnected) {
            try await app.client.setStartBeforeLogin(profile.id, enabled: true, onConnection: connection)
        }
        #expect(await transport.requests.count == before)
        await app.client.disconnect()
    }

    @Test(arguments: [true, false])
    func `a connection replaced while the key is read gets neither the arming nor the start-up choice`(armed: Bool) async throws {
        let store = InterruptingSecretStore()
        var (transport, app, profile, connection) = try await armedAfterInstall(store: store)
        if !armed { await transport.queue([.status(.idle)], for: .status) }
        profile.macOptions.startBeforeLogin = true
        await store.interrupt { [transport, app] in
            await transport.interrupt()
            _ = try? await app.refreshDaemon()
        }
        await #expect(throws: DaemonError.disconnected) {
            try await app.restoreAutomaticStart(profile, onConnection: connection)
        }
        #expect(await app.client.connected, "the replacement connection is up")
        #expect(await !transport.requests.contains(where: isAutomaticStart))
        await app.client.disconnect()
    }
}
