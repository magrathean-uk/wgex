// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXProfileStore

/// Mac backend. The injected transport is the only communication channel.
public actor DaemonClient: TunnelBackend {
    public nonisolated let capabilities: BackendCapabilities = [
        .killSwitch, .lockdown, .captiveWindow, .startBeforeLogin, .transportSwitching, .allowLAN, .onDemand,
    ]

    package let transport: any XPCTransport
    /// The update hand-over is asking an older service to step aside on this transport; nothing else may connect meanwhile.
    package var preparingOlderService = false
    package let version: String
    private let build: Int
    /// Version sent in the handshake; `wgex doctor` prints it.
    public nonisolated var clientVersion: String {
        version
    }

    /// Build participating in update negotiation.
    public var clientBuild: Int {
        build
    }

    private let minimumDaemonBuild: Int
    package let clock: XPCClock
    private let secretStore: any SecretStore?
    package let statuses = StatusBroadcast()
    private var connectionState: DaemonConnectionState = .disconnected(lastError: nil)
    private var connectionObservers: [UUID: AsyncStream<DaemonConnectionState>.Continuation] = [:]
    private var wifiRequestObservers: [UUID: AsyncStream<String>.Continuation] = [:]
    package var connected = false
    private var recoverySubscriptionPending = false
    /// The daemon cannot decode `statusTelemetry` (an older protocol-8 build); reset for each daemon instance.
    package var telemetryUnsupported = false
    package var sequenceFloor: UInt64 = 0
    package var sameInstanceEvidence = false
    private var daemonInstanceID: UUID?
    private var lastHello: HelloReply?
    package var stopped = false
    package var epoch = 0
    private var connectionTask: Task<HelloReply, any Error>?
    /// M04-T38: the in-flight `connectionTask` takes connection setup's status read (`observing`).
    private var connectionTaskObserves = false
    package var reconnectTask: Task<Void, Never>?
    /// Asks for the events again after the service dropped this connection's subscription; one per connection.
    private var renewalTask: Task<Void, Never>?
    private var subscriptionLost = false
    package var pendingIntent = UUID()
    /// M04-T37 fix round 1: the unregister lease the daemon last granted, on the connection that granted it.
    package var unregisterLease: UnregisterLease?
    package var surfaceVisible = true
    package var stalenessTask: Task<Void, Never>?
    /// The wait until the last status expires; tests replace it so the evaluation runs on injected time.
    package var stalenessSleep: @Sendable (Duration) async throws -> Void = { try await ContinuousClock().sleep(for: $0) }
    /// How long, and how often, `firstConnectWithSelfTest` retries a confirm the daemon refused as busy (a reassert at the
    /// moment of the pass); tests shorten both.
    package var confirmRetryPause: Duration = .seconds(1)
    package var confirmRetryWindow: Duration = .seconds(20)
    private var eventPump: OrderedEventPump?
    package var lastMeasuredStatus: TunnelStatus?
    package var connectionStartedAt = Date()
    package let jitter: @Sendable () -> Double
    private var secretReferences: [UUID: AppSecretReferences] = [:]
    package var daemonDocuments: [UUID: TunnelProfile] = [:]
    package var revisions: [UUID: UInt64] = [:]
    package var conflictedProfiles: Set<UUID> = []
    public package(set) var lastGeneration: Generation?

    public init(
        transport: any XPCTransport,
        clientVersion: String,
        clientBuild: Int,
        minimumDaemonBuild: Int = ProtocolCompatibility.minimumDaemonBuild,
        secretStore: any SecretStore? = nil,
        clock: XPCClock = .continuous,
        jitter: @escaping @Sendable () -> Double = { Double.random(in: 0.8 ... 1.2) },
        surfaceVisible: Bool = true,
    ) {
        self.transport = transport
        version = clientVersion
        build = clientBuild
        self.minimumDaemonBuild = minimumDaemonBuild
        self.secretStore = secretStore
        self.clock = clock
        self.jitter = jitter
        self.surfaceVisible = surfaceVisible
    }

    /// App-only account registration; account references never cross XPC.
    public func setSecretReferences(_ references: AppSecretReferences, for profileID: UUID) {
        secretReferences[profileID] = references
    }

    @discardableResult
    public func connect() async throws -> HelloReply {
        try await connect(observing: true)
    }

    /// `observing: false` leaves the first status read to the caller, so connection setup spends no sequence number the caller
    /// would never see (DEC-011, M03-T01).
    /// M04-T38: a caller that takes no status read (the app's guarded stop) waits for an in-flight observing attempt (a
    /// reconnect) but never inherits its failure: when it failed, and the client was not stopped, the caller connects on its
    /// own, so a failed status read never stops a request the daemon can serve.
    package func connect(observing: Bool) async throws -> HelloReply {
        guard !preparingOlderService else { throw DaemonError.busy }
        while true {
            if connected, let lastHello {
                return lastHello
            }
            guard let inFlight = connectionTask else { break }
            guard !observing, connectionTaskObserves else { return try await inFlight.value }
            do { return try await inFlight.value } catch where !stopped {
                if connectionTask == inFlight {
                    connectionTask = nil
                }
            }
        }
        stopped = false
        labLog("connecting")
        publishConnection(.connecting)
        let attemptEpoch = epoch
        let task = Task { try await self.establish(epoch: attemptEpoch, observing: observing) }
        connectionTask = task
        connectionTaskObserves = observing
        // Only this attempt's own state: a caller that replaced a failed attempt (above), or a later epoch, owns its own.
        defer {
            if connectionTask == task {
                connectionTask = nil
            }
        }
        do { return try await task.value }
        catch {
            if connectionTask == task {
                publishConnection(.disconnected(lastError: DaemonConnectionFailure(error)))
            }
            throw error
        }
    }

    /// Raw typed command path for CLI and app settings. Mutations are never replayed automatically.
    public func request(_ request: Request, authorization: Data? = nil, expectedGeneration: Generation? = nil) async throws -> Reply {
        if [.stop, .stopCurrent, .abortCutover].contains(request.kind) {
            pendingIntent = UUID()
        }
        try await ready()
        return try await exchange(request, authorization: authorization, expectedGeneration: expectedGeneration)
    }

    /// Connects when needed and retries a subscription that recovery refused.
    package func ready() async throws {
        if !connected {
            _ = try await connect()
        }
        if recoverySubscriptionPending {
            do {
                _ = try await exchange(.subscribeEvents(includeLogs: false))
                recoverySubscriptionPending = false
            } catch DaemonError.recovering { /* Status and recovery-safe commands remain available. */ }
        }
    }

    package func exchange(
        _ request: Request, authorization: Data? = nil, expectedGeneration: Generation? = nil, secrets: Data? = nil,
        unlessCutoverArmed: Bool = false, onlyCutoverTrial: UUID? = nil, switchingTo: UUID? = nil,
    ) async throws -> Reply {
        let envelope = try Envelope(
            authorization: authorization, expectedGeneration: expectedGeneration,
            unlessCutoverArmed: unlessCutoverArmed ? true : nil, onlyCutoverTrial: onlyCutoverTrial, switchingTo: switchingTo,
            body: request,
        ).encoded()
        let requestEpoch = epoch
        let reply: Reply
        do { reply = try await WireCodec.decode(Reply.self, from: transport.send(envelope, secrets: secrets)) }
        catch {
            if (error as? DaemonError) == .disconnected {
                interrupted(epoch: requestEpoch)
            }
            throw error
        }
        if case let .error(error) = reply {
            if error == .secureInstallRequired {
                publishConnection(.secureInstallRequired(daemonBuild: lastHello?.daemonBuild ?? build))
            }
            throw error
        }
        return reply
    }

    /// Conflicts require explicit refreshRevision; unknown outcomes refresh before a later save.
    public func install(_ profile: TunnelProfile) async throws(TunnelError) {
        let document = daemonDocument(profile)
        do {
            try await installDocument(document)
            daemonDocuments[profile.id] = document
        } catch DaemonError.tunnel(.revisionConflict) {
            conflictedProfiles.insert(profile.id); throw .revisionConflict
        } catch { throw Self.map(error) }
    }

    package func daemonDocument(_ profile: TunnelProfile) -> TunnelProfile {
        var document = profile
        let bindings = secretReferences[profile.id]
        document.secrets = SecretReferences(
            privateKey: .daemonStore(id: bindings?.privateKey.id ?? profile.id),
            presharedKeys: Dictionary(uniqueKeysWithValues: profile.secrets.presharedKeys.map { peer, reference in
                (peer, Self.daemonReference(
                    reference,
                    account: bindings?.presharedKeys[peer],
                    previous: daemonDocuments[profile.id]?.secrets.presharedKeys[peer],
                ))
            }),
            carrierCredentials: Dictionary(uniqueKeysWithValues: profile.secrets.carrierCredentials.map { transport, reference in
                (transport, Self.daemonReference(
                    reference,
                    account: bindings?.carrierCredentials[transport],
                    previous: daemonDocuments[profile.id]?.secrets.carrierCredentials[transport],
                ))
            }),
        )
        document.original = nil
        return document
    }

    public func remove(_ id: UUID, purgeSecrets: Bool) async throws(TunnelError) {
        do { try await removeRegistration(id, purgeSecrets: purgeSecrets) }
        catch { throw Self.map(error) }
    }

    public func start(_ id: UUID, transport selection: TransportID?) async throws(TunnelError) {
        let intent = UUID()
        pendingIntent = intent
        do {
            if !connected {
                _ = try await connect()
            }
            guard pendingIntent == intent else { throw DaemonError.tunnel(.cancelled) }
            guard lastHello?.daemonBuild == build else { throw DaemonError.disconnected }
            var secrets = try await secretData(id)
            defer { secrets.resetBytes(in: 0 ..< secrets.count) }
            guard pendingIntent == intent else { throw DaemonError.tunnel(.cancelled) }
            let reply = try await exchange(
                .startIntent(profileID: id, transport: selection, hasSecrets: !secrets.isEmpty),
                secrets: secrets.isEmpty ? nil : secrets,
            )
            guard case let .started(generation) = reply else { throw DaemonError.malformedMessage }
            if pendingIntent != intent {
                _ = try? await exchange(.stop(profileID: id, reason: .userRequested), expectedGeneration: generation)
                throw DaemonError.tunnel(.cancelled)
            }
            lastGeneration = generation
        } catch { throw Self.map(error) }
    }

    public func stop(_ id: UUID) async throws(TunnelError) {
        do { _ = try await request(.stop(profileID: id, reason: .userRequested)) }
        catch { throw Self.map(error) }
    }

    private func interrupted(epoch callbackEpoch: Int) {
        guard callbackEpoch == epoch, !stopped else { return }
        epoch += 1
        pendingIntent = UUID()
        labLog("connection interrupted")
        publishConnection(.disconnected(lastError: .unavailable))
        connected = false
        lastHello = nil
        connectionTask?.cancel()
        connectionTask = nil
        endRenewal()
        publishUnavailable()
        scheduleReconnect()
    }

    public func disconnect() async {
        stopped = true
        pendingIntent = UUID()
        stalenessTask?.cancel(); stalenessTask = nil
        eventPump?.close(); eventPump = nil
        publishUnavailable()
        publishConnection(.disconnected(lastError: nil))
        epoch += 1
        connected = false
        lastHello = nil
        reconnectTask?.cancel()
        reconnectTask = nil
        connectionTask?.cancel()
        connectionTask = nil
        endRenewal()
        await transport.invalidate()
    }

    deinit { stalenessTask?.cancel(); reconnectTask?.cancel(); connectionTask?.cancel(); renewalTask?.cancel(); eventPump?.close() }
}

extension DaemonClient {
    /// `remove` with the daemon's own refusal, which tells the app a permanent one from one to retry. What the client
    /// remembered of the registration goes with it, also when the daemon had none: a revision kept past the removal would
    /// refuse the next install of the same tunnel as a conflict.
    public func removeRegistration(_ id: UUID, purgeSecrets: Bool) async throws {
        do {
            guard case .ok = try await request(.removeProfile(id, purgeSecrets: purgeSecrets)) else { throw DaemonError.malformedMessage }
        } catch let error as DaemonError {
            if case .profileNotFound = error {
                forgetRegistration(id)
            } else {
                revisions[id] = nil // A lost reply leaves the outcome open: the next install reads the revision again.
            }
            throw error
        }
        forgetRegistration(id)
    }

    private func forgetRegistration(_ id: UUID) {
        secretReferences.removeValue(forKey: id)
        revisions.removeValue(forKey: id)
        conflictedProfiles.remove(id)
        daemonDocuments.removeValue(forKey: id)
    }

    private func establish(epoch attemptEpoch: Int, observing: Bool) async throws -> HelloReply {
        do {
            let pump = OrderedEventPump { [weak self] bytes in await self?.receive(bytes, epoch: attemptEpoch) }
            eventPump?.close(); eventPump = pump
            try await transport.connect(callbacks: XPCClientCallbacks(
                event: { bytes in pump.enqueue(bytes) },
                provideSecrets: { [weak self] id in
                    guard let self else { throw DaemonError.secretsUnavailable }
                    return try await provideSecrets(id, epoch: attemptEpoch)
                },
                invalidated: { [weak self] in await self?.interrupted(epoch: attemptEpoch) },
            ))
            let hello = try await greet()
            try DaemonClientError.admit(hello, build: build, minimumDaemonBuild: minimumDaemonBuild)
            guard attemptEpoch == epoch, !stopped else { throw DaemonError.disconnected }
            if daemonInstanceID != hello.instanceID {
                daemonInstanceID = hello.instanceID
                sequenceFloor = 0
                sameInstanceEvidence = false
                telemetryUnsupported = false
            }
            connected = true
            connectionStartedAt = Date()
            beginStalenessClock()
            do {
                _ = try await exchange(.subscribeEvents(includeLogs: false))
                recoverySubscriptionPending = false
            } catch DaemonError.recovering {
                recoverySubscriptionPending = true
            }
            let status = observing ? try await initialStatus() : nil
            guard attemptEpoch == epoch, !stopped else { throw DaemonError.disconnected }
            if let status {
                acceptStatus(status)
            }
            lastHello = hello
            labLog("connected")
            publishConnection(.connected(daemonBuild: hello.daemonBuild))
            return hello
        } catch {
            connected = false
            await transport.invalidate()
            throw error
        }
    }

    private static func daemonReference(_ reference: SecretRef, account: SecretID?, previous: SecretRef?) -> SecretRef {
        if let account {
            return .daemonStore(id: account.id)
        }
        if let previous {
            return previous
        }
        if case .daemonStore = reference {
            return reference
        }
        return .daemonStore(id: UUID())
    }

    // M1-12: explicit module-only access satisfies SwiftLint without exposing this helper to the package.
    // swiftformat:disable:next redundantInternal
    internal func secretData(_ id: UUID) async throws -> Data {
        guard let secretStore, let references = secretReferences[id] else { return Data() }
        do {
            let wire = try await references.wireBytes(from: secretStore, profileID: id)
            guard wire.count <= DaemonDispatcher.maximumPayloadSize else { throw DaemonError.messageTooLarge(wire.count) }
            return wire.withUnsafeBytes { Data($0) }
        } catch {
            labLog("secrets unavailable")
            throw DaemonError.secretsUnavailable
        }
    }

    private func provideSecrets(_ id: UUID, epoch callbackEpoch: Int) async throws -> Data {
        guard connected, callbackEpoch == epoch, lastHello?.daemonBuild == build else { throw DaemonError.handshakeRequired }
        let bytes = try await secretData(id)
        guard !bytes.isEmpty else { throw DaemonError.secretsUnavailable }
        return bytes
    }

    private func receive(_ bytes: Data, epoch callbackEpoch: Int) async {
        guard connected, callbackEpoch == epoch, let event = try? WireCodec.decode(Event.self, from: bytes) else { return }
        labLog("event received")
        switch event {
        case let .status(status): acceptStatus(status)
        case .subscriptionLost:
            labLog("subscription lost")
            subscriptionLost = true
            if renewalTask == nil {
                renewalTask = Task { await self.renewSubscription(on: callbackEpoch) }
            }
        case let .wifiNetworkRequested(interfaceName):
            for observer in wifiRequestObservers.values {
                observer.yield(interfaceName)
            }
        case .statistics, .log, .needsSecrets: break
        }
    }

    /// Longest pause between two requests for the events: another client may hold the last place for a while.
    private static let renewalCeiling = 30.0

    /// Subscribes again, then reads the status once for what was missed. A refusal that can pass (the places are taken, the
    /// service is busy) is asked again on the same connection, because nothing else would: no interruption follows it, and a
    /// place that becomes free is not announced. Any other failure ends it, and a lost connection subscribes when it is back.
    private func renewSubscription(on connection: Int) async {
        defer {
            if epoch == connection { renewalTask = nil }
        }
        var seconds = 1.0
        while subscriptionLost, epoch == connection, !Task.isCancelled {
            subscriptionLost = false
            do {
                _ = try await exchange(.subscribeEvents(includeLogs: false), on: connection)
            } catch let error as DaemonError where [.subscriptionLimit, .busy, .rateLimited, .recovering].contains(error) {
                guard epoch == connection else { return }
                subscriptionLost = true
                do { try await clock.sleep(.seconds(min(Self.renewalCeiling, seconds * max(0.8, min(1.2, jitter()))))) } catch { return }
                seconds = min(Self.renewalCeiling, seconds * 2)
                continue
            } catch { return }
            // The events are back whether or not this read succeeds; the staleness clock judges the status by itself.
            if case let .status(status)? = try? await exchange(.status, on: connection) {
                acceptStatus(status, requestEpoch: connection)
            }
        }
    }

    private func endRenewal() {
        renewalTask?.cancel()
        renewalTask = nil
        subscriptionLost = false
    }
}

public extension DaemonClient {
    /// Interface names the daemon asks the app to read (ADR-030 section 3); the app answers with ``reportWiFiNetwork(_:)``.
    func wifiNetworkRequests() -> AsyncStream<String> {
        let id = UUID()
        let (stream, continuation) = AsyncStream<String>.makeStream(bufferingPolicy: .bufferingNewest(8))
        wifiRequestObservers[id] = continuation
        continuation.onTermination = { [weak self] _ in
            Task { await self?.removeWiFiRequestObserver(id) }
        }
        return stream
    }

    private func removeWiFiRequestObserver(_ id: UUID) {
        wifiRequestObservers.removeValue(forKey: id)
    }

    /// Arms on-demand; secrets travel in the separate argument as for start, or through the app handoff from the CLI.
    func armOnDemand(_ id: UUID) async throws {
        _ = try await connect()
        guard lastHello?.daemonBuild == build else { throw DaemonError.disconnected }
        var secrets = try await secretData(id)
        defer { secrets.resetBytes(in: 0 ..< secrets.count) }
        guard case .ok = try await exchange(
            .armOnDemand(profileID: id, hasSecrets: !secrets.isEmpty),
            secrets: secrets.isEmpty ? nil : secrets,
        ) else { throw DaemonError.malformedMessage }
    }

    /// Disarms on-demand, stopping the profile if it is intended.
    func disarmOnDemand(_ id: UUID) async throws {
        guard case .ok = try await request(.disarmOnDemand(profileID: id)) else { throw DaemonError.malformedMessage }
    }

    /// Relays the app's Wi-Fi reading; the daemon holds it in memory only.
    func reportWiFiNetwork(_ observation: WiFiObservation) async throws {
        guard case .ok = try await request(.reportWiFiNetwork(observation)) else { throw DaemonError.malformedMessage }
    }
}

public extension DaemonClient {
    /// Replays the latest state to each observer, including late app scene subscribers.
    func connectionStates() -> AsyncStream<DaemonConnectionState> {
        let id = UUID()
        let (stream, continuation) = AsyncStream<DaemonConnectionState>.makeStream(bufferingPolicy: .bufferingNewest(64))
        connectionObservers[id] = continuation
        continuation.yield(connectionState)
        continuation.onTermination = { [weak self] _ in
            Task { await self?.removeConnectionObserver(id) }
        }
        return stream
    }

    private func removeConnectionObserver(_ id: UUID) {
        connectionObservers.removeValue(forKey: id)
    }

    package func secureInstallVerified() {
        if case .secureInstallRequired = connectionState, connected, let lastHello {
            publishConnection(.connected(daemonBuild: lastHello.daemonBuild))
        }
    }

    /// Replays actual client connectivity after a UI-only update workflow ends.
    func republishConnectionState() {
        publishConnection(connectionState)
    }

    package func connectionStateSnapshot() -> DaemonConnectionState {
        connectionState
    }

    package func publishConnection(_ state: DaemonConnectionState) {
        connectionState = state
        for observer in connectionObservers.values {
            observer.yield(state)
        }
    }

    /// Startup intent carries secrets separately, exactly like startIntent.
    func setStartBeforeLogin(_ id: UUID, enabled: Bool) async throws {
        _ = try await connect()
        guard lastHello?.daemonBuild == build else { throw DaemonError.disconnected }
        var secrets = enabled ? try await secretData(id) : Data()
        defer { secrets.resetBytes(in: 0 ..< secrets.count) }
        guard case .ok = try await exchange(
            .setStartBeforeLoginIntent(profileID: id, enabled: enabled),
            secrets: secrets.isEmpty ? nil : secrets,
        ) else { throw DaemonError.malformedMessage }
    }
}

/// M04-T37: the app's requests that would end an armed cutover trial. The daemon refuses them with
/// `DaemonError.cutoverArmed` while a trial is armed, with no state change, and the app then asks the user. The CLI never
/// sends them: its stops stay unconditional.
public extension DaemonClient {
    /// Stops the current intent unless a cutover trial is armed.
    func stopCurrentUnlessCutoverArmed(switchingTo: UUID? = nil) async throws {
        pendingIntent = UUID()
        try await readyForGuardedRequest()
        _ = try await exchange(.stopCurrent(reason: .userRequested), unlessCutoverArmed: true, switchingTo: switchingTo)
    }

    /// Disarms on-demand, stopping the profile if it is intended, unless a cutover trial is armed for it.
    func disarmOnDemandUnlessCutoverArmed(_ id: UUID) async throws {
        try await readyForGuardedRequest()
        guard case .ok = try await exchange(.disarmOnDemand(profileID: id), unlessCutoverArmed: true) else {
            throw DaemonError.malformedMessage
        }
    }

    /// Before the app unregisters the daemon (Register Again): refused while a trial is armed; once granted, a cutover start
    /// is refused for `seconds` or until this daemon exits. Sent only on a live connection: a daemon this client cannot
    /// reach answers `disconnected`, and the app then reads status. An older daemon answers `malformedMessage`. The grant is
    /// kept with its connection for ``holdsUnregisterLease()``.
    func quiesceForUnregister(seconds: Int = 15) async throws {
        guard connected else { throw DaemonError.disconnected }
        unregisterLease = nil
        let connection = epoch
        // Measured before the request: the daemon's lease ends no earlier than this.
        let ends = clock.now() + TimeInterval(seconds)
        guard case .ok = try await exchange(.quiesceForUnregister(seconds: seconds), on: connection) else {
            throw DaemonError.malformedMessage
        }
        unregisterLease = UnregisterLease(connection: connection, seconds: seconds, ends: ends)
    }

    /// M04-T37 fix round 1: just before the unregister. True only while the lease is still held by the daemon that granted
    /// it: unexpired, on the same connection (no restart or reconnect since), and renewed there now, which a trial armed
    /// since would refuse. False means ask for the lease again.
    func holdsUnregisterLease() async -> Bool {
        guard let lease = unregisterLease, connected, epoch == lease.connection, clock.now() < lease.ends else { return false }
        do { try await quiesceForUnregister(seconds: lease.seconds) } catch { return false }
        return unregisterLease?.connection == lease.connection
    }

    /// Ends the armed trial `trial` explicitly (`abortCutover` naming it), after the user chose End Trial on it. The daemon
    /// refuses with `cutoverTrialChanged` when that trial was confirmed, replaced or is gone.
    func endCutoverTrial(_ trial: UUID) async throws {
        pendingIntent = UUID()
        try await readyForGuardedRequest()
        guard case .ok = try await exchange(.abortCutover, onlyCutoverTrial: trial) else { throw DaemonError.malformedMessage }
    }

    /// M04-T37 fix round 1: the app's guarded requests connect without connection setup's status read, so a failed read
    /// never stops a Disconnect or Cancel the daemon could serve; the daemon itself refuses them while a trial is armed.
    /// M04-T38: nor does the failed read of an observing reconnect in flight; the request connects on its own after it.
    private func readyForGuardedRequest() async throws {
        if !connected {
            _ = try await connect(observing: false)
        }
        try await ready()
    }
}

/// M04-T37 fix round 1: an unregister lease the daemon granted on one connection (``DaemonClient/epoch``).
package struct UnregisterLease: Sendable, Equatable {
    package let connection: Int
    package let seconds: Int
    /// The client clock's end of the lease, measured before the request was sent.
    package let ends: TimeInterval
}
