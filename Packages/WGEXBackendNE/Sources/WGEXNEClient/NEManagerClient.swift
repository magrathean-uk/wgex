// SPDX-License-Identifier: Apache-2.0 AND MIT
// swiftformat:disable redundantInternal

// Adapted from firezone swift/apple FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift at
// 229ac31b37b5fbde2961e7f87df8181abd7fd46f, Apache-2.0
// Copyright Firezone, Inc. Licensed under Apache-2.0; see Vendor/firezone/NOTICE and LICENSE.
import Foundation
import WGEXCore

/// Preferences operations are serialised across suspension points by a FIFO gate. Intent revisions suppress obsolete starts/stops after a
/// newer user request arrives. Status follows the manager that is up: a tunnel started from Settings > VPN, by on-demand or by this client
/// is reported against its own profile id, and a switch moves the report to the manager coming up.
public actor NEManagerClient: TunnelBackend {
    public nonisolated let capabilities: BackendCapabilities = [.onDemand, .allowLAN, .transportSwitching]
    internal let system: any VPNManagerSystem
    private let platform: ProfilePlatform
    private let identifiers: BuildIdentifiers
    private let purge: @Sendable (UUID) async throws -> Void
    internal let providerMessageTimeout: Duration
    private let restartConfirmationTimeout: Duration
    internal let sleep: @Sendable (Duration) async throws -> Void
    private nonisolated let hub = StatusHub()
    private var records: [VPNManagerRecord]?
    private var busy = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var intent: UInt64 = 0
    private var generation = Generation.initial
    /// The manager whose status is reported.
    internal var focus: UUID?
    /// Latest status per manager from the system's events.
    private var statuses: [UUID: VPNStatus] = [:]
    /// Profile id per manager, kept across reloads so a status always names its profile.
    private var profileIDs: [UUID: UUID] = [:]
    private var published: (manager: UUID, status: VPNStatus)?
    private var sequences: [UUID: UInt64] = [:]
    private var observer: Task<Void, Never>?
    /// What each running tunnel last took, kept from the moment a changed profile is saved over it until the change is
    /// applied or the tunnel goes down, so a retried install re-applies a change that failed instead of skipping it.
    private var unapplied: [UUID: VPNManagerRecord] = [:]
    /// The manager whose statistics subscription may be active: set once the request is handed to the system, cleared only
    /// once an unsubscribe has followed it, so no subscription the provider took or may still take is ever left untracked.
    internal var statisticsSubscription: UUID?
    /// Statistics requests run one at a time, in arrival order, apart from the preferences gate.
    internal var statisticsBusy = false
    internal var statisticsWaiters: [CheckedContinuation<Void, Never>] = []
    /// Advanced by every start, stop and remove as it arrives. An install belongs to the operation current when it
    /// arrived; a later start, stop or remove supersedes it.
    private var operation: UInt64 = 0
    /// The restart confirmation under way, ended as interrupted the moment a newer operation arrives.
    private var confirmation: (operation: UInt64, gate: SingleResume<Void>)?
    /// A failed save invalidates the entire loaded cache, even if its value appears equivalent.
    public private(set) var failedWrite = false
    package var pendingOperationCount: Int {
        waiters.count
    }

    package var pendingStatisticsOperationCount: Int {
        statisticsWaiters.count
    }

    public init(
        system: any VPNManagerSystem, platform: ProfilePlatform, identifiers: BuildIdentifiers = .current,
        purgeSecrets: @escaping @Sendable (UUID) async throws -> Void = { _ in throw TunnelError.backendUnavailable },
        providerMessageTimeout: Duration = .seconds(10),
        restartConfirmationTimeout: Duration = .seconds(45),
        sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) },
    ) {
        self.system = system; self.platform = platform; self.identifiers = identifiers; purge = purgeSecrets
        self.providerMessageTimeout = providerMessageTimeout; self.restartConfirmationTimeout = restartConfirmationTimeout
        self.sleep = sleep
    }

    /// What `install` throws when an edit's restart stopped the tunnel and it did not come back (start refused, or down
    /// again before connecting); the tunnel is then down. The code is outside the engine's own (-1 to -9, -99, wgex.h).
    public static let reconnectFailure = TunnelError.engine(code: -100)

    /// Also loads the managers and starts observing them, so a tunnel that is already up is reported at launch without any other call.
    public nonisolated func statusUpdates() -> AsyncStream<TunnelStatus> {
        let stream = hub.stream()
        Task { [weak self] in await self?.prime() }
        return stream
    }

    /// A connected manager takes a changed profile without a manual reconnect, as the official app does: protection flags that only a new
    /// connection reads restart it; any other change to what the tunnel uses reloads it through the provider, falling back to stop and
    /// start when the reload cannot be delivered. A reload the provider rejects has already ended the tunnel there; its error is thrown
    /// here. Names and on-demand rules apply with the save alone.
    ///
    /// Returning means the edit has finished applying, never merely that it was requested:
    /// - a profile whose tunnel is not running, or a name or on-demand change, once it is saved;
    /// - an in-place reload once the provider answers `.ok`, which it sends only after the running tunnel has taken the new settings;
    /// - a restart (protection flags, or a reload that could not be delivered or read) only once the system reports the edited manager
    ///   connected after this install's own start, which it requests only after the stop is confirmed and only while the manager holds this
    ///   edit's revision (`VPNManagerSystem.startConfirmed`).
    ///
    /// Otherwise it throws: `reconnectFailure` when the restarted tunnel did not come back (it is then down); `.cancelled` when the caller
    /// is cancelled or a start, stop or remove arrives while the restart waits (that newer operation goes ahead at once, and a connection
    /// seen later never completes this install; a newer install waits for this one, so it decides on the tunnel this one left); `.timedOut`
    /// when the stop is not confirmed in time (the old profile may still run; a retry applies the edit again) or no connection is seen
    /// within the restart's bound (`restartConfirmationTimeout`; no timer ever ends it in success); and the save's or the provider's own
    /// error otherwise.
    public func install(_ profile: TunnelProfile) async throws(TunnelError) {
        _ = try await installProfile(profile)
    }

    /// `install`, also saying whether the tunnel was left running a session older than the saved protection flags: the system
    /// had it coming up or going down (not idle, not connected), so it was not restarted; the session is recorded as older, as
    /// `saveConfiguration` records it, and a later `install` that finds it connected restarts it. The caller marks it pending.
    /// The decision is taken on the status the reload inside the gate has just read, never on the event-fed status.
    @discardableResult
    public func installProfile(_ profile: TunnelProfile) async throws(TunnelError) -> Bool {
        let arrival = operation
        await acquire()
        defer { release() }
        do {
            guard !profile.validate().contains(where: { $0.severity == .error }) else {
                throw TunnelError.invalidConfiguration(.invalidProfile)
            }
            try await loadIfNeeded(reloading: true)
            let configuration = ProtocolConfigurationBuilder.build(profile, platform: platform, identifiers: identifiers)
            let old = find(profile.id)
            // Installing never changes which configuration is enabled: iOS enables one VPN configuration at a time, across apps,
            // and enabling another deselects the one that runs. An existing manager keeps its flag and a new one starts
            // disabled; starting a tunnel or turning on on-demand is what enables one.
            var desired = old ?? VPNManagerRecord(id: profile.id, configuration: configuration, name: profile.name, isEnabled: false)
            desired.configuration = configuration; desired.name = profile.name
            desired.isOnDemandEnabled = old?.isOnDemandEnabled ?? false
            desired.profileRevision = Self.profileRevision(profile)
            try await write(desired)
            guard let old, Self.isUp(old.status) else { return false }
            // The saved record says what the tunnel should run, not what it runs: a change saved by an install whose
            // apply failed is compared against what the tunnel took last, so the retry applies it again.
            let running = unapplied[old.id] ?? old
            unapplied[old.id] = running
            guard Self.isRunning(old.status) else {
                return Self.needsNewSession(running, desired)
            }
            try await apply(desired, over: running, operation: arrival)
            unapplied[old.id] = nil
            return false
        } catch { throw Self.map(error) }
    }

    /// Saves the tunnel's configuration from its profile now and does nothing else: no start, stop, reload or restart, and no
    /// change to whether the manager is enabled or armed for on-demand, which stay as the system has them. The manager must
    /// exist (a configuration is never created here). Returns whether the tunnel was in any state other than idle when it was
    /// written: that session read the older configuration, and a later `install` still restarts it for what it did not take.
    /// Validated as `install` is; a refused permission prompt is `.permissionDenied`.
    @discardableResult
    public func saveConfiguration(_ profile: TunnelProfile) async throws(TunnelError) -> Bool {
        await acquire()
        defer { release() }
        do {
            guard !profile.validate().contains(where: { $0.severity == .error }) else {
                throw TunnelError.invalidConfiguration(.invalidProfile)
            }
            try await loadIfNeeded(reloading: true)
            guard let old = find(profile.id) else { throw TunnelError.profileNotFound(profile.id) }
            var desired = old
            desired.configuration = ProtocolConfigurationBuilder.build(profile, platform: platform, identifiers: identifiers)
            desired.name = profile.name
            desired.profileRevision = Self.profileRevision(profile)
            let live = Self.isUp(old.status)
            if live {
                unapplied[old.id] = unapplied[old.id] ?? old
            }
            try await write(desired)
            return live
        } catch { throw Self.map(error) }
    }

    /// The configuration the system holds for a tunnel, read fresh; nil when it has none or cannot be read.
    public func savedConfiguration(_ id: UUID) async -> ProtocolConfiguration? {
        await acquire()
        defer { release() }
        guard await (try? loadIfNeeded(reloading: true)) != nil else { return nil }
        return find(id)?.configuration
    }

    /// True when the system has no live connection for the tunnel (or no manager for it); nil when that cannot be read.
    public func isIdle(_ id: UUID) async -> Bool? {
        await acquire()
        defer { release() }
        guard await (try? loadIfNeeded(reloading: true)) != nil else { return nil }
        return find(id).map { !Self.isUp($0.status) } ?? true
    }

    /// What the app's reconcile needs, from ONE gated load: every saved tunnel configuration with whether its tunnel is idle
    /// (no live connection). nil when the system cannot be read.
    public func savedTunnels() async -> [SavedTunnel]? {
        await acquire()
        defer { release() }
        guard await (try? loadIfNeeded(reloading: true)) != nil else { return nil }
        return records?.map {
            SavedTunnel(profileID: $0.configuration.profileID, configuration: $0.configuration, isIdle: !Self.isUp($0.status))
        }
    }

    /// The system's connected date of the tunnel's current connection; nil when it is not connected or unknown.
    public func connectedDate(of id: UUID) async -> Date? {
        await system.connectedDate(id)
    }

    /// When the running tunnel was started inside the provider process, asked of the provider itself; nil when the tunnel is not
    /// running, the provider does not answer or the answer cannot be read. It does not change when the tunnel reasserts.
    public func providerSessionStart(of id: UUID) async -> Date? {
        guard let exchange = try? send(id, .sessionStart),
              case let .sessionStart(date)? = try? await awaitReply(exchange) else { return nil }
        return date
    }

    /// Arms the manager when its saved on-demand rules hold any rule and disarms it otherwise; never starts or stops a tunnel.
    public func followOnDemandRules(_ id: UUID) async throws(TunnelError) {
        await acquire(); defer { release() }
        do {
            try await loadIfNeeded(reloading: true)
            guard var record = find(id) else { throw TunnelError.profileNotFound(id) }
            record.isOnDemandEnabled = !record.configuration.onDemandRules.isEmpty
            // On-demand only fires for the enabled configuration, so arming it enables this one.
            record.isEnabled = record.isEnabled || record.isOnDemandEnabled
            try await write(record)
        } catch { throw Self.map(error) }
    }

    public func remove(_ id: UUID, purgeSecrets: Bool) async throws(TunnelError) {
        intent &+= 1
        supersede()
        await acquire()
        defer { release() }
        do {
            try await loadIfNeeded()
            guard let record = find(id) else { throw TunnelError.profileNotFound(id) }
            try await system.remove(record.id)
            records = nil; statuses[record.id] = nil; profileIDs[record.id] = nil; unapplied[record.id] = nil
            if focus == record.id {
                focus = nil; published = nil; hub.publish(.idle)
            }
            if purgeSecrets {
                try await purge(id)
            }
        } catch { throw Self.map(error) }
    }

    public func start(_ id: UUID, transport: TransportID?) async throws(TunnelError) {
        intent &+= 1
        supersede()
        let revision = intent
        await acquire()
        defer { release() }
        do {
            guard revision == intent else { throw TunnelError.cancelled }
            try await loadIfNeeded(reloading: true)
            guard var record = find(id) else { throw TunnelError.profileNotFound(id) }
            record.isEnabled = true; record.isOnDemandEnabled = !record.configuration.onDemandRules.isEmpty
            try await write(record)
            guard revision == intent else { throw TunnelError.cancelled }
            generation = generation.next(); focus = record.id
            publish(.connecting, for: record.id)
            do { try await system.start(record.id, transport: transport?.rawValue) }
            catch {
                // A refused start brings no status change with it: the report must not stay at "connecting" for a tunnel
                // that is not coming up.
                if !VPNManagerRecord.isLive(statuses[record.id] ?? .disconnected) {
                    publish(.disconnected, for: record.id)
                }
                throw error
            }
        } catch { throw Self.map(error) }
    }

    public func stop(_ id: UUID) async throws(TunnelError) {
        _ = try await stopTunnel(id)
    }

    /// `stop`, also saying whether on-demand could be turned off first. When the settings cannot be read, the on-demand write
    /// is skipped and the system is still asked to stop the tunnel (the adapter keeps the last loaded manager); the result is
    /// then `.onDemandMayRestart`: the saved rules may bring the tunnel back, and the caller should say so.
    @discardableResult
    public func stopTunnel(_ id: UUID) async throws(TunnelError) -> StopOutcome {
        intent &+= 1
        supersede()
        let revision = intent
        await acquire()
        defer { release() }
        do {
            var outcome = StopOutcome.stopped
            var known: VPNManagerRecord?
            do {
                try await loadIfNeeded(reloading: true)
            } catch {
                guard !Self.isCancellation(error) else { throw error }
                outcome = .onDemandMayRestart
            }
            if outcome == .stopped {
                guard let record = find(id) else { throw TunnelError.profileNotFound(id) }
                known = record
            }
            guard revision == intent else { throw TunnelError.cancelled }
            if var record = known {
                record.isOnDemandEnabled = false
                try await write(record)
                guard revision == intent else { throw TunnelError.cancelled }
            }
            // Stopping a profile that is not up never takes the report from the tunnel that is.
            if focus == nil || focus == id || VPNManagerRecord.isLive(statuses[id] ?? known?.status ?? .disconnected) {
                focus = id; publish(.disconnecting, for: id)
            }
            try await system.stop(known?.id ?? id)
            return outcome
        } catch { throw Self.map(error) }
    }

    /// Explicit shutdown releases the status observation without a retained actor/task cycle.
    public func shutdown() {
        observer?.cancel(); observer = nil
    }
}

private extension NEManagerClient {
    func apply(_ desired: VPNManagerRecord, over old: VPNManagerRecord, operation: UInt64) async throws {
        if Self.needsNewSession(old, desired) {
            try await restart(desired, operation: operation)
        } else if old.profileRevision != desired.profileRevision {
            try await reloadTunnel(desired, operation: operation)
        }
    }

    /// The provider reloads in place and, if that fails, ends the tunnel itself; a reload it never received or answered
    /// in an unknown form is replaced by stop and start, so the tunnel never runs half of each profile.
    func reloadTunnel(_ record: VPNManagerRecord, operation: UInt64) async throws {
        let reply: ProviderReply
        do {
            reply = try await awaitReply(send(record.id, .reload(profileID: record.configuration.profileID)))
        } catch {
            guard !Self.isCancellation(error) else { throw error }
            try await restart(record, operation: operation)
            return
        }
        switch reply {
        case .ok: return
        case let .error(failure): throw failure
        default: try await restart(record, operation: operation)
        }
    }

    /// Stop, confirmed down by the system, then a start that counts only once the edited manager is seen connected.
    func restart(_ record: VPNManagerRecord, operation: UInt64) async throws {
        try await system.stop(record.id)
        // Down now: whatever runs next reads the saved profile, whether or not this start completes.
        unapplied[record.id] = nil
        try await confirmStart(record, operation: operation)
    }

    /// Ends any restart confirmation still waiting, as interrupted, and opens a new operation.
    func supersede() {
        operation &+= 1
        confirmation?.gate.finish(.failure(TunnelError.cancelled))
        confirmation = nil
    }

    /// The first outcome wins: the system's confirmation (connected or failed), the bound (`.timedOut`, never success) or
    /// interruption (caller cancelled, newer operation). Losers are cancelled; the lossy status stream is never read.
    func confirmStart(_ record: VPNManagerRecord, operation: UInt64) async throws {
        guard operation == self.operation else { throw TunnelError.cancelled }
        let gate = SingleResume<Void>(), system = system, sleep = sleep, bound = restartConfirmationTimeout
        let id = record.id, revision = record.profileRevision
        confirmation = (operation, gate)
        defer {
            if confirmation?.gate === gate {
                confirmation = nil
            }
        }
        do {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                    gate.install(continuation)
                    gate.attach(Task.detached {
                        do {
                            try await system.startConfirmed(id, revision: revision)
                            gate.finish(.success(()))
                        } catch { gate.finish(.failure(error)) }
                    })
                    gate.attach(Task.detached {
                        do {
                            try await sleep(bound)
                            gate.finish(.failure(TunnelError.timedOut))
                        } catch {}
                    })
                }
            } onCancel: { gate.finish(.failure(CancellationError())) }
        } catch {
            if Self.isCancellation(error) || (error as? TunnelError) == .timedOut {
                throw error
            }
            throw Self.reconnectFailure
        }
    }

    /// Replaces the idle report of a tunnel that failed to start by one that says why. Dropped when anything newer
    /// has happened to that manager meanwhile, so a later start or stop is never overwritten.
    func reportStartFailure(_ id: UUID, reason: TunnelError, after sequence: UInt64) {
        guard sequences[id] == sequence, statuses[id] == .disconnected, focus == id,
              published?.manager == id, published?.status == .disconnected else { return }
        var snapshot = Self.status(.disconnected, generation: generation)
        snapshot.phase = .failed(reason, blockedByPolicy: false, needsSecrets: reason == .secretsUnavailable)
        hub.publish(snapshot)
    }

    func prime() async {
        guard records == nil || observer == nil else { return }
        await acquire()
        defer { release() }
        try? await loadIfNeeded()
    }

    func publish(_ status: VPNStatus, for manager: UUID) {
        var snapshot = Self.status(status, generation: generation)
        // An idle snapshot names no tunnel, as the daemon's does.
        snapshot.activeProfileID = status == .disconnected ? nil : profileIDs[manager] ?? manager
        published = (manager, status)
        hub.publish(snapshot)
    }

    /// A manager coming up takes the report whoever started it; one going down is reported only while it holds the report,
    /// and hands it to another manager that is already up. The adapter repeats every manager's status on each change, so
    /// a repeated status is no change: a manager still listed as connected while another comes up keeps no claim.
    func receive(_ event: VPNStatusEvent) {
        let id = event.managerID
        // Only managers this client loaded count: another VPN's tunnel never takes the report or the statistics.
        guard profileIDs[id] != nil, event.sequence > sequences[id, default: 0] else { return }
        sequences[id] = event.sequence
        guard statuses[id] != event.status else { return }
        let previous = statuses[id]
        statuses[id] = event.status
        if let index = records?.firstIndex(where: { $0.id == id }) {
            records?[index].status = event.status
        }
        // A tunnel that has gone down reads the saved profile when it next connects.
        if event.status == .disconnected || event.status == .invalid {
            unapplied[id] = nil
        }
        // A tunnel that never came up leaves its reason with the system, not in the status.
        if previous == .connecting, event.status == .disconnected {
            let system = system
            Task { [weak self] in
                if let reason = await system.lastDisconnectReason(id) {
                    await self?.reportStartFailure(id, reason: reason, after: event.sequence)
                }
            }
        }
        if VPNManagerRecord.isLive(event.status) {
            let continuing = published.map { $0.manager == id && VPNManagerRecord.isLive($0.status) } ?? false
            if !continuing {
                generation = generation.next()
            }
            focus = id
            publish(event.status, for: id)
        } else if focus == id {
            let next = statuses.filter { $0.key != id && VPNManagerRecord.isLive($0.value) }.min { $0.key.uuidString < $1.key.uuidString }
            if event.status != .disconnecting, let next {
                generation = generation.next(); focus = next.key
                publish(next.value, for: next.key)
            } else {
                publish(event.status, for: id)
            }
        }
    }

    /// `reloading` reads the system's configurations again first: iOS changes them behind the client (another VPN selected in
    /// Settings, a configuration saved elsewhere), and a write built from an older copy would put that older state back.
    func loadIfNeeded(reloading: Bool = false) async throws {
        if records == nil || reloading {
            try await reload()
        }
        if focus == nil, let record = Self.preferred(records ?? []) {
            focus = record.id
            publish(record.status, for: record.id)
        }
        if observer == nil {
            let stream = await system.statusEvents()
            observer = Task { [weak self] in
                for await event in stream {
                    guard !Task.isCancelled else { break }
                    await self?.receive(event)
                }
            }
        }
    }

    func reload() async throws {
        records = nil
        let loaded = try await system.loadAll().filter { $0.configuration.providerBundleIdentifier == identifiers.tunnelExtension }
        records = loaded
        for record in loaded {
            profileIDs[record.id] = record.configuration.profileID
        }
    }

    func find(_ id: UUID) -> VPNManagerRecord? {
        records?.first { $0.configuration.profileID == id }
    }

    func write(_ desired: VPNManagerRecord) async throws {
        if !failedWrite, records?.contains(desired) == true {
            return
        }
        for attempt in 0 ... 1 {
            do {
                try await system.save(desired)
            } catch {
                failedWrite = true; records = nil
                // A refused permission prompt is final: a second save would only ask again.
                guard attempt == 0, (error as? TunnelError) != .permissionDenied else { throw error }
                // Never reuse a manager mutated by the failed save. The adapter replaces its objects on load.
                try await reload()
                continue
            }
            // The system accepted the save: it stands whatever the follow-up read does. A failed read only drops the cache,
            // so the next gated operation reads again.
            failedWrite = false
            do { try await reload() } catch { records = nil }
            return
        }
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
}

/// Both names use the same serialised implementation; existing NEManagerClient callers remain valid.
public typealias NETunnelBackend = NEManagerClient
