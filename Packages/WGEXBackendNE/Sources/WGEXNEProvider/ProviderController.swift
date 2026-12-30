// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

import Foundation
import WGEXCore
import WGEXEngineInterface

/// Extension lifecycle actor. All effects pass through seams; no engine binary is linked here.
public actor ProviderController {
    public typealias EngineFactory = @Sendable (EngineConfiguration) throws -> any EngineControlling
    public private(set) var status = TunnelStatus.idle
    public private(set) var lastStopReason: Int?
    public private(set) var typedStopReason: ProviderStopReason?
    private let system: any ProviderSystem
    private let profiles: any ProviderProfileLoading
    private let secrets: any ProviderSecretLoading
    internal let resolver: any ProviderEndpointResolving
    internal let clock: any ProviderClock
    internal let pathFailureLog: @Sendable (String) -> Void
    private let logSink: any ProviderLogSink
    private var logRing = ProviderLogRing()
    private var engineLines = LogLineCoalescer()
    private var logTask: Task<Void, Never>?
    private let platform: ProfilePlatform
    private let makeEngine: EngineFactory
    internal var engine: any EngineControlling?
    private var startTask: Task<Void, any Error>?
    internal var profile: TunnelProfile?
    internal var generation = Generation.initial
    private var revision: UInt64 = 0
    private var activeRevision: UInt64?
    private var busy = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    /// How many callers wait for the lifecycle lock; tests order their events by it.
    package var lifecycleWaiterCount: Int { waiters.count }
    private var sleepInstant: TimeInterval?
    internal var sleeping = false
    private var lastHandshake: Date?
    internal var path = ProviderPath(satisfied: true)
    package var boundInterface: UInt32? // The interface the engine's sockets are bound to; nil while unbound.
    /// The path on which an endpoint is still not known: the lookup is repeated until every endpoint is, or the path changes.
    internal var unresolvedPath: ProviderPath?
    /// The peers a lookup on this path left without an address, once it has found one for others; nil before that.
    internal var missingEndpoints: Set<PublicKey>?
    /// Failed or partial lookups in a row on this path; sets the wait before the next one.
    internal var failedLookups = 0
    /// The number of the newest endpoint lookup; the result or failure of an older one is discarded.
    internal var latestLookup: UInt64 = 0
    private var eventTask: Task<Void, Never>?
    private var pathTask: Task<Void, Never>?
    /// The endpoint lookup under way for the path stream or a retry, and the timer that starts the next retry.
    internal var lookupTask: Task<Void, Never>?
    internal var retryTask: Task<Void, Never>?
    private var reassertTask: Task<Void, Never>?
    /// What NE believes: set after the first successful start, cleared only by a stop, `fail()` or a failed initial start.
    /// Unlike an engine being up, it survives a reload's teardown and a superseded start, so overlapping reloads stay reloads.
    private var connected = false
    private var cancelledGeneration: Generation?

    public init(
        system: any ProviderSystem, profiles: any ProviderProfileLoading, secrets: any ProviderSecretLoading,
        resolver: any ProviderEndpointResolving, clock: any ProviderClock = SystemProviderClock(),
        platform: ProfilePlatform, engineFactory: @escaping EngineFactory,
        logSink: any ProviderLogSink = UnifiedProviderLogSink(),
    ) {
        self.init(
            system: system, profiles: profiles, secrets: secrets, resolver: resolver, clock: clock, platform: platform,
            engineFactory: engineFactory, pathFailureLog: { _ in }, logSink: logSink,
        )
    }

    /// `pathFailureLog` also receives the fixed text of a path change that failed to resolve; a cancelled resolve is
    /// never reported. Every line, that one included, goes to `logSink`.
    package init(
        system: any ProviderSystem, profiles: any ProviderProfileLoading, secrets: any ProviderSecretLoading,
        resolver: any ProviderEndpointResolving, clock: any ProviderClock, platform: ProfilePlatform,
        engineFactory: @escaping EngineFactory, pathFailureLog: @escaping @Sendable (String) -> Void,
        logSink: any ProviderLogSink = UnifiedProviderLogSink(),
    ) {
        self.system = system; self.profiles = profiles; self.secrets = secrets; self.resolver = resolver
        self.clock = clock; self.platform = platform; makeEngine = engineFactory; self.pathFailureLog = pathFailureLog
        self.logSink = logSink
    }

    public func startTunnel(profileID: UUID) async throws {
        revision &+= 1
        let token = revision
        startTask?.cancel()
        let work = Task { try await self.performStart(profileID: profileID, token: token) }
        startTask = work
        defer {
            if token == revision {
                startTask = nil
            }
        }
        try await withTaskCancellationHandler { try await work.value } onCancel: { work.cancel() }
    }

    private func performStart(profileID: UUID, token: UInt64) async throws {
        await acquire()
        defer { release() }
        guard token == revision else { throw TunnelError.cancelled }
        // A reload of a connected tunnel keeps the old settings until the new ones replace them (ENGINE-03).
        let reload = connected
        await cleanup(clearingSettings: !reload)
        generation = generation.next()
        status.phase = .preparing(generation)
        log(reload ? "Tunnel reloading" : "Tunnel starting")
        do {
            let loaded = try await profiles.load(profileID)
            guard !loaded.validate().contains(where: { $0.severity == .error }) else {
                throw TunnelError.invalidConfiguration(.invalidProfile)
            }
            let keys = try await secrets.load(for: loaded)
            let resolver = resolver
            let interfaceIndex = path.interfaceIndex
            let endpoints = try await withProviderDeadlineValue(clock: clock, seconds: 10) {
                try await resolver.resolve(loaded, interfaceIndex: interfaceIndex)
            }
            // Under Force all traffic (iPhone and iPad) no name is looked up (M08-R01 F2).
            let excludedNames = NESettingsGenerator.appliesExclusions(loaded, platform: platform) ? loaded.exclusions.hostNames : []
            let found = await resolver.resolveExclusions(excludedNames, interfaceIndex: interfaceIndex)
            try check(token)
            profile = loaded
            status.phase = .configuring(generation)
            // A name whose addresses are all the tunnel's own gets no route, so it is reported like one that was not found.
            status.unresolvedExclusions = excludedNames.filter { NESettingsGenerator.usable(found[$0] ?? [], in: loaded).isEmpty }
            // Ports need the Mac packet filter (DEC-126) and Force all traffic stops the rest; both are only reported here.
            (status.unsupportedExclusionPorts, status.forceAllIgnoredExclusions) = NESettingsGenerator.ignored(loaded, platform: platform)
            let settings = try NESettingsGenerator.generate(
                loaded, platform: platform, resolvedExclusions: found.values.flatMap(\.self),
            )
            let system = system
            try await withProviderDeadline(clock: clock, seconds: 10) { try await system.apply(settings) }
            try check(token)
            try await configureEngine(loaded, keys: keys, endpoints: endpoints, token: token)
            try await startMonitoring()
            // The monitors were awaited: a stop, a newer start or a cancellation may have arrived meanwhile.
            try check(token)
            activeRevision = token
            connected = true
            status.phase = .active(generation); status.protection = .unknown
            log("Tunnel active")
        } catch {
            // An initial start throws and NE handles it; a failed reload leaves NE connected, so it ends the tunnel itself.
            if reload, token == revision {
                throw await fail(error)
            }
            // A start superseded while NE is connected leaves the old settings for the newer start or the stop to replace.
            let superseded = token != revision
            await cleanup(clearingSettings: !(superseded && connected))
            let failure = Self.failure(error)
            status.phase = .failed(failure, blockedByPolicy: false, needsSecrets: failure == .secretsUnavailable)
            log("Tunnel start failed: \(ProviderLogText.failure(failure))")
            throw failure
        }
    }

    public func stopTunnel(reason: Int) async {
        revision &+= 1
        startTask?.cancel(); startTask = nil
        await acquire()
        defer { release() }
        connected = false
        lastStopReason = reason
        let typed = ProviderStopReason(rawValue: reason)
        typedStopReason = typed
        log("Tunnel stopping: reason \(reason) (\(String(describing: typed)))")
        status.phase = .stopping(generation, reason: typed.lifecycleReason)
        // An unstructured child deliberately shields teardown from caller cancellation.
        let shield = Task { await self.cleanup() }
        await shield.value
        status = .idle
        log("Tunnel stopped")
    }

    public func sleep() async {
        guard isActive else { return }
        await acquire()
        defer { release() }
        guard isActive, engine != nil else { return }
        sleepInstant = clock.continuousNow; sleeping = true
        log("Sleep")
        // Nothing is looked up again on a timer while the device sleeps; `wake()` does it.
        retryTask?.cancel(); retryTask = nil
    }

    /// Only a wake that follows a recorded sleep of this generation acts. A failing engine call ends the tunnel here
    /// (cleanup and cancel), so the method does not throw for it; the signature stays for the extension shells.
    public func wake() async throws {
        guard isActive, sleeping else { return }
        await acquire()
        defer { release() }
        guard isActive, sleeping, let engine else { return }
        let delta = sleepInstant.map { clock.continuousNow - $0 } ?? 0
        let age = lastHandshake.map { clock.wallNow.timeIntervalSince($0) } ?? .infinity
        sleepInstant = nil; sleeping = false
        log("Wake")
        do {
            // Without a network the recorded interface may be gone, for example an unplugged adapter.
            try await bindSockets(engine, to: path.satisfied ? path.interfaceIndex : nil)
            if age > 110 || delta > 5 {
                await beginReasserting(.wake)
                try await engine.forceHandshake()
            }
        } catch {
            await fail(error)
            return
        }
        failedLookups = 0
        lookUpAgain()
    }

    public func statistics() async throws -> TunnelStatistics {
        guard let engine else { throw TunnelError.backendUnavailable }
        return try await engine.statistics()
    }

    public func handle(_ data: Data) async -> Data? {
        do {
            let message = try ProviderCodec.decode(ProviderMessage.self, from: data)
            let reply: ProviderReply
            switch message {
            case .status: reply = .status(status)
            case .statistics: reply = try await .statistics(statistics())
            case let .reload(id): try await startTunnel(profileID: id); reply = .ok
            case let .setTransport(spec):
                try await setTransport(spec); reply = .ok
            case let .logs(since):
                reply = .logs(logRing.lines(since: since))
            }
            return try ProviderCodec.encode(reply)
        } catch { return try? ProviderCodec.encode(ProviderReply.error(Self.failure(error))) }
    }
}

internal extension ProviderController {
    var isActive: Bool {
        guard activeRevision == revision else { return false }
        return switch status.phase {
        case .active, .reasserting: true
        default: false
        }
    }

    private func configureEngine(
        _ loaded: TunnelProfile, keys: borrowing ParsedSecrets, endpoints: [PublicKey: Endpoint], token: UInt64,
    ) async throws {
        let descriptor = try await system.findUTunDescriptor()
        guard descriptor >= 0 else {
            // Nothing else can carry the packets, so the start ends here and the log says why.
            log("No tunnel interface descriptor found")
            throw TunnelError.backendUnavailable
        }
        try check(token)
        // Opened on the interface already known, so the opening update has nothing left to bind.
        let created = try makeEngine(EngineConfiguration(
            tun: .networkExtension(descriptor: descriptor), bindInterfaceIndexV4: path.interfaceIndex,
            bindInterfaceIndexV6: path.interfaceIndex, mobileQuirks: true, processLimits: .constrained,
        ))
        engine = created; boundInterface = path.interfaceIndex
        let document = try UAPIEncoder.fullConfiguration(loaded, secrets: keys, endpoints: endpoints)
        // EngineConfiguration.mobileQuirks applies DisableSomeRoaming after every setConfiguration.
        try await created.setConfiguration(document)
        try check(token)
        try await created.up()
        try check(token)
    }

    private func startMonitoring() async throws {
        guard let engine else { throw TunnelError.backendUnavailable }
        let events = await engine.events
        let current = generation
        eventTask = Task { [weak self] in
            for await event in events {
                guard !Task.isCancelled else { break }
                await self?.engineEvent(event, generation: current)
            }
        }
        let logs = await engine.logs
        logTask = Task { [weak self] in
            for await line in logs {
                guard !Task.isCancelled else { break }
                await self?.engineLog(line, generation: current)
            }
        }
        let paths = await system.paths()
        pathTask = Task { [weak self] in
            var first = true
            for await path in paths {
                guard !Task.isCancelled else { break }
                // The monitor's opening update only describes where the tunnel already is.
                if first, path.satisfied {
                    first = false
                    await self?.recordBaseline(path, generation: current)
                    continue
                }
                first = false
                await self?.takePath(path, generation: current)
            }
        }
    }

    /// The first update after monitoring starts is the baseline (a device always delivers one): it is recorded and the
    /// sockets are bound to its interface. Nothing is resolved again and nothing reasserts, since nothing has changed.
    /// An opening update that is unsatisfied takes the ordinary path-change route instead.
    private func recordBaseline(_ next: ProviderPath, generation current: Generation) async {
        await acquire()
        defer { release() }
        // A path change that got in first is newer than this opening update.
        guard isActive, current == generation, path == ProviderPath(satisfied: true), let engine else { return }
        path = next
        guard let index = next.interfaceIndex, boundInterface != index else { return }
        do {
            try await bindSockets(engine, to: index)
        } catch {
            await fail(error)
        }
    }

    private func engineEvent(_ event: EngineEvent, generation: Generation) async {
        guard generation == self.generation, engine != nil else { return }
        if case let .engine(lifecycle) = event {
            await engineLifecycle(lifecycle, generation: generation)
        }
        if case .txWithoutRx = event, unresolvedPath != nil {
            await retryLookup(generation: generation)
        }
        if case let .handshakeCompleted(_, at) = event {
            lastHandshake = at; status.health.lastHandshake = at
            status.record(TunnelEvent(date: at, kind: .handshakeCompleted, generation: generation))
            if case .reasserting = status.phase {
                log("Reassert ended: handshake completed")
            }
            status.phase = .active(generation)
            reassertTask?.cancel(); reassertTask = nil
            await system.setReasserting(false)
        }
    }

    /// A closed device and an exhausted rebind are fatal: the engine cannot carry traffic, so the tunnel ends and on-demand
    /// restarts it. A rebind that fails while there is no network is not: the tunnel waits, as it does for any other loss of
    /// network, and the next satisfied path binds the sockets again. Nor is one for an interface that the tunnel has left
    /// since: the lookup for the new network binds the sockets there, whether it succeeds or fails. A restored
    /// configuration is only logged; the previous one is still active.
    ///
    /// ENGINE-16, documented rather than filtered: the vendored `tun_darwin.go` turns the utun interface's up/down flags
    /// into device Up/Down events outside this controller's model. Nothing here filters them; a device that ends up closed
    /// is reported as `deviceClosed` and handled below.
    private func engineLifecycle(_ event: EngineLifecycleEvent, generation current: Generation) async {
        let failure: EngineError
        switch event {
        case .deviceClosed: failure = .deviceClosed
        case .socketsBumped(ok: false): failure = .bind
        case .configRestored:
            log("Engine rejected a configuration and restored the previous one")
            return
        case .socketsBumped(ok: true): return
        }
        // Read before the wait for the lock: its holder may be binding the sockets to the new network just now.
        let bound = boundInterface
        await acquire()
        defer { release() }
        guard current == generation, isActive else { return }
        if failure == .bind, !path.satisfied {
            log("Sockets not rebound: no network")
            return
        }
        if failure == .bind, bound != path.interfaceIndex {
            log("Sockets not rebound: their network was left")
            return
        }
        await fail(failure)
    }

    /// Ends the tunnel after a post-start failure: tear everything down, report the failure, then ask NE to cancel,
    /// once per generation. Callers hold the lifecycle lock.
    @discardableResult
    func fail(_ error: any Error) async -> TunnelError {
        let failure = Self.failure(error)
        let failed = generation
        connected = false
        log("Tunnel ended: \(ProviderLogText.failure(failure))")
        await cleanup()
        status.phase = .failed(failure, blockedByPolicy: false, needsSecrets: failure == .secretsUnavailable)
        if cancelledGeneration != failed {
            cancelledGeneration = failed
            await system.cancel(failure)
        }
        return failure
    }

    /// Reasserting ends with a handshake, a failure, or this timeout (WireGuard's REKEY_ATTEMPT_TIME is 90 s); the timeout
    /// returns the phase to active and leaves the stale handshake in health.
    func beginReasserting(_ reason: ReassertReason) async {
        let deadline = clock.continuousNow + 90
        let clock = clock
        let current = generation
        status.phase = .reasserting(current, reason: reason)
        log("Reasserting: \(String(describing: reason))")
        reassertTask?.cancel()
        reassertTask = Task { [weak self] in
            do {
                try await clock.sleep(until: deadline)
                await self?.reassertTimedOut(generation: current)
            } catch { /* A handshake, failure or teardown ended the wait. */ }
        }
        await system.setReasserting(true)
    }

    private func reassertTimedOut(generation current: Generation) async {
        // A sleep that had already ended when a newer reassertion cancelled it still arrives here, as a cancelled task.
        guard !Task.isCancelled, current == generation, case .reasserting = status.phase else { return }
        reassertTask = nil
        status.phase = .active(current)
        log("Reassert timed out")
        await system.setReasserting(false)
    }

    /// Every line is fixed text; nothing from a profile, a key or an endpoint is interpolated.
    func log(_ line: String) {
        logRing.append(line, at: clock.wallNow)
        logSink.write(line)
    }

    private func engineLog(_ line: EngineLogLine, generation current: Generation) {
        guard current == generation, engine != nil else { return }
        if let text = engineLines.admit(ProviderLogText.engine(line), at: clock.continuousNow) {
            log(text)
        }
    }

    private func check(_ token: UInt64) throws {
        guard token == revision, !Task.isCancelled else { throw TunnelError.cancelled }
    }

    private func cleanup(clearingSettings: Bool = true) async {
        eventTask?.cancel(); eventTask = nil; pathTask?.cancel(); pathTask = nil; logTask?.cancel(); logTask = nil
        reassertTask?.cancel(); reassertTask = nil
        cancelLookups()
        for owed in engineLines.drain() {
            log(owed)
        }
        if let engine {
            try? await engine.down(); await engine.shutdown()
        }
        engine = nil; profile = nil; lastHandshake = nil
        sleeping = false; sleepInstant = nil
        path = ProviderPath(satisfied: true); boundInterface = nil
        let system = system
        let clock = clock
        let shield = Task {
            if clearingSettings {
                try? await withProviderDeadline(clock: clock, seconds: 10) { try await system.apply(nil) }
            }
            await system.setReasserting(false)
        }
        await shield.value
    }

    func acquire() async {
        if busy {
            await withCheckedContinuation { waiters.append($0) }
        } else {
            busy = true
        }
    }

    func release() {
        if waiters.isEmpty {
            busy = false
        } else {
            waiters.removeFirst().resume()
        }
    }

    private func setTransport(_ spec: TransportSpec) async throws {
        guard let engine else { throw TunnelError.backendUnavailable }
        try await engine.setTransport(spec)
    }
}
