// SPDX-License-Identifier: Apache-2.0 AND MIT
// swiftformat:disable redundantInternal

// Adapted from firezone swift/apple FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift at
// 3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7, Apache-2.0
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
    internal nonisolated let hub = StatusHub()
    private var records: [VPNManagerRecord]?
    private var busy = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var intent: UInt64 = 0
    internal var generation = Generation.initial
    /// The manager whose status is reported.
    internal var focus: UUID?
    /// Latest status per manager from the system's events.
    internal var statuses: [UUID: VPNStatus] = [:]
    /// Profile id per manager, kept while a successful load still lists the manager, so a status always names its profile.
    internal var profileIDs: [UUID: UUID] = [:]
    internal var published: (manager: UUID, status: VPNStatus)?
    /// What the running session's provider has said of its exclusions; nil until it has answered (NEManagerClient+Report.swift).
    internal var providerReport: ProviderReport?
    /// Advanced by every reload, so an answer the provider gave before it is not taken for the new settings.
    internal var reloads: UInt64 = 0
    /// What happened since this client was made, with the handshakes the provider has told of, oldest first.
    internal var events: [TunnelEvent] = []
    internal var sequences: [UUID: UInt64] = [:]
    /// Which connection attempt of a manager a start-failure reason belongs to: advanced by each real change of its status and by
    /// each start, stop or remove of its tunnel as it arrives. A repeated status leaves it, and an entry is never dropped.
    internal var attempts: [UUID: UInt64] = [:]
    private var observer: Task<Void, Never>?
    /// The manager this client is restarting: its new session already has its generation.
    private var restarting: UUID?
    /// What each running tunnel last took, kept from the moment a changed profile is saved over it until the change is
    /// applied or the tunnel goes down, so a retried install re-applies a change that failed instead of skipping it.
    private var unapplied: [UUID: VPNManagerRecord] = [:]
    /// Tunnels that were coming up when a change a reload can bring was saved: it is applied as soon as they are connected.
    private var awaitingConnection: Set<UUID> = []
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
    /// - a profile whose tunnel is not running, or a name or on-demand change, once it is saved; a tunnel that is only coming up
    ///   takes a changed server, key, address or exclusion by a reload as soon as it is connected;
    /// - an in-place reload once the provider answers `.ok`, which it sends only after the running tunnel has taken the new settings;
    /// - a restart (protection flags, or a reload that could not be delivered or read) only once the system reports the edited manager
    ///   connected after this install's own start, which it requests only after the stop is confirmed and only while the manager holds this
    ///   edit's revision (`VPNManagerSystem.startConfirmed`).
    ///
    /// Otherwise it throws: `reconnectFailure` when the restarted tunnel did not come back (it is then down); `.cancelled` when the caller
    /// is cancelled or a start, stop or remove arrives while the restart waits (that newer operation goes ahead at once, and a connection
    /// seen later never completes this install; a newer install waits for this one, so it decides on the tunnel this one left); `.timedOut`
    /// when the stop is not confirmed in time (the old profile may still run; a retry applies the edit again) or no connection is seen
    /// within the restart's bound (`restartConfirmationTimeout`; no timer ever ends it in success); `.profileNotFound` or
    /// `.revisionConflict` when the configuration was deleted or changed by someone else while it was being saved, and only then: what
    /// they left stands and nothing of this edit was saved; and the save's or the provider's own error otherwise.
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
            var new = VPNManagerRecord(id: profile.id, configuration: configuration, name: profile.name, isEnabled: false)
            new.profileRevision = Self.profileRevision(profile)
            let desired = try await write(profile.id) { current in
                // Only a tunnel that had no configuration gets a new one: one deleted since is not brought back.
                guard current != nil || old == nil else { throw TunnelError.profileNotFound(profile.id) }
                return try new.replacing(old, in: current)
            }
            guard let old, Self.isUp(old.status) else { return false }
            // The saved record says what the tunnel should run, not what it runs: a change saved by an install whose
            // apply failed is compared against what the tunnel took last, so the retry applies it again.
            let running = unapplied[old.id] ?? old
            // The save has read the system again, so a tunnel that finished connecting meanwhile takes the change now.
            let status = find(profile.id)?.status ?? old.status
            unapplied[old.id] = Self.isUp(status) ? running : nil
            guard Self.isRunning(status) else {
                let older = Self.isUp(status) && Self.needsNewSession(running, desired)
                if Self.isUp(status), !older, running.profileRevision != desired.profileRevision {
                    awaitingConnection.insert(old.id)
                }
                return older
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
            var new = old
            new.configuration = ProtocolConfigurationBuilder.build(profile, platform: platform, identifiers: identifiers)
            new.name = profile.name
            new.profileRevision = Self.profileRevision(profile)
            let live = Self.isUp(old.status)
            if live {
                unapplied[old.id] = unapplied[old.id] ?? old
            }
            try await write(profile.id) { current in
                guard let current else { throw TunnelError.profileNotFound(profile.id) }
                return try new.replacing(old, in: current)
            }
            return live
        } catch { throw Self.map(error) }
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

    /// Arms the manager when its saved on-demand rules hold any rule and disarms it otherwise; never starts or stops a tunnel,
    /// this one or another: a manager that is not the enabled one stays so while another WGEX tunnel is up or armed.
    @discardableResult
    public func followOnDemandRules(_ id: UUID) async throws(TunnelError) -> OnDemandOutcome {
        await acquire(); defer { release() }
        do {
            try await loadIfNeeded(reloading: true)
            var waits = false
            let wasEnabled = find(id)?.isEnabled == true
            try await write(id) { current in
                guard var record = current else { throw TunnelError.profileNotFound(id) }
                record.isOnDemandEnabled = !record.configuration.onDemandRules.isEmpty
                // On-demand only fires for the enabled configuration, so arming it enables this one, unless that takes another
                // tunnel (and its kill switch) down or stops its rules, or the person selected another VPN during a failed save.
                waits = record.isOnDemandEnabled && !record.isEnabled && (wasEnabled || records?.contains {
                    $0.id != record.id && (Self.isUp($0.status) || ($0.isEnabled && $0.isOnDemandEnabled))
                } == true)
                record.isEnabled = record.isEnabled || (record.isOnDemandEnabled && !waits)
                return record
            }
            return waits ? .waitsForStart : .followed
        } catch { throw Self.map(error) }
    }

    public func remove(_ id: UUID, purgeSecrets: Bool) async throws(TunnelError) {
        intent &+= 1
        supersede()
        endAttempt(ofProfile: id)
        await acquire()
        defer { release() }
        do {
            try await loadIfNeeded()
            guard let record = find(id) else { throw TunnelError.profileNotFound(id) }
            try await system.remove(record.id)
            records = nil; statuses[record.id] = nil; profileIDs[record.id] = nil; unapplied[record.id] = nil
            awaitingConnection.remove(record.id)
            if focus == record.id {
                focus = nil; published = nil; providerReport = nil; hub.publish(composed(.disconnected))
            }
            if purgeSecrets {
                try await purge(id)
            }
        } catch { throw Self.map(error) }
    }

    public func start(_ id: UUID, transport: TransportID?) async throws(TunnelError) {
        intent &+= 1
        supersede()
        endAttempt(ofProfile: id)
        let revision = intent
        await acquire()
        defer { release() }
        do {
            guard revision == intent else { throw TunnelError.cancelled }
            try await loadIfNeeded(reloading: true)
            let record = try await write(id) { current in
                guard var record = current else { throw TunnelError.profileNotFound(id) }
                record.isEnabled = true; record.isOnDemandEnabled = !record.configuration.onDemandRules.isEmpty
                return record
            }
            guard revision == intent else { throw TunnelError.cancelled }
            generation = generation.next(); focus = record.id
            publish(.connecting, for: record.id)
            do { try await system.start(record.id, transport: transport?.rawValue) }
            catch {
                // A refused start brings no status change with it: the report must not stay at "connecting" for a tunnel
                // that is not coming up.
                note(.failed(Self.map(error)))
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
    /// then `.onDemandMayRestart`: the saved rules may bring the tunnel back, and the caller should say so. Before the first
    /// successful read the system has no manager to stop, and the stop throws `.backendUnavailable`.
    @discardableResult
    public func stopTunnel(_ id: UUID) async throws(TunnelError) -> StopOutcome {
        intent &+= 1
        supersede()
        endAttempt(ofProfile: id)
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
            if known != nil {
                try await write(id) { current in
                    guard var record = current else { throw TunnelError.profileNotFound(id) }
                    record.isOnDemandEnabled = false
                    return record
                }
                guard revision == intent else { throw TunnelError.cancelled }
            }
            let read = find(id)?.status ?? known?.status
            if let read, !Self.isUp(read) {
                // Already down: no change will be notified, so nothing is shown as stopping. A report that still has it up
                // takes what was just read.
                if let published, published.manager == id, Self.isUp(published.status) {
                    statuses[id] = read
                    report(read, of: id)
                }
            } else if profileIDs[id] != nil,
                      focus == nil || focus == id || VPNManagerRecord.isLive(statuses[id] ?? known?.status ?? .disconnected)
            {
                // Stopping a profile that is not up never takes the report from the tunnel that is.
                focus = id; publish(.disconnecting, for: id)
            }
            try await stopReported(id, last: known?.status)
            // The stop is confirmed, with or without a notification that says so.
            await settle(id, assumed: .disconnecting, unread: .disconnected)
            return outcome
        } catch { throw Self.map(error) }
    }

    /// Explicit shutdown releases the status observation without a retained actor/task cycle.
    public func shutdown() {
        observer?.cancel(); observer = nil
    }
}

private extension NEManagerClient {
    /// A stop that was refused or not confirmed leaves the tunnel as the system has it, not at "disconnecting".
    func stopReported(_ id: UUID, last: VPNStatus?) async throws {
        do { try await system.stop(id) }
        catch {
            if published?.manager == id, published?.status == .disconnecting, let status = statuses[id] ?? last {
                publish(status, for: id)
            }
            throw error
        }
    }

    /// Ends a status this client assumed for its own operation when no notification has ended it: reads the system and
    /// reports what it says, or `unread` when it cannot be read. A newer status, heard meanwhile, stands.
    func settle(_ id: UUID, assumed: VPNStatus, unread: VPNStatus?) async {
        guard published?.manager == id, published?.status == assumed else { return }
        try? await reload()
        guard let status = find(id)?.status ?? unread, status != assumed,
              published?.manager == id, published?.status == assumed else { return }
        statuses[id] = status
        report(status, of: id)
    }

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
        case .ok: providerReloaded(record.id)
        case let .error(failure):
            // Of an install these two mean that nothing was saved (`write`), and here the new configuration is.
            if case .profileNotFound = failure { throw TunnelError.backendUnavailable }
            throw failure == .revisionConflict ? TunnelError.backendUnavailable : failure
        default: try await restart(record, operation: operation)
        }
    }

    /// Stop, confirmed down by the system, then a start that counts only once the edited manager is seen connected. On-demand
    /// stays armed: a rule that brings the tunnel back at once starts it with the saved profile, and turning it off here would
    /// leave the device without its tunnel for longer, also with always-on lockdown.
    func restart(_ record: VPNManagerRecord, operation: UInt64) async throws {
        try await system.stop(record.id)
        // Down now: whatever runs next reads the saved profile, whether or not this start completes.
        unapplied[record.id] = nil
        guard focus == record.id, published?.manager == record.id else {
            return try await confirmStart(record, operation: operation)
        }
        // The session is over, whether or not the status stream shows it: its measurements and late answers are retired.
        restarting = record.id
        defer { restarting = nil }
        generation = generation.next()
        publish(.connecting, for: record.id)
        do { try await confirmStart(record, operation: operation) }
        catch {
            await settle(record.id, assumed: .connecting, unread: nil)
            throw error
        }
        // The system has been seen connected; the stream may not have said so yet, or may never.
        if published?.manager == record.id, published?.status == .connecting {
            statuses[record.id] = .connected
            report(.connected, of: record.id)
        }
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

    /// Applies a change that was saved while the tunnel was coming up, now that it is connected. The session may have read it
    /// already; a second reload changes nothing then. A change of the flags waits for the person's restart instead.
    func applyAwaited(_ id: UUID) async {
        let arrival = operation
        await acquire()
        defer { release() }
        guard let running = unapplied[id], await (try? loadIfNeeded(reloading: true)) != nil,
              let saved = records?.first(where: { $0.id == id }), Self.isRunning(saved.status),
              !Self.needsNewSession(running, saved) else { return }
        do {
            try await apply(saved, over: running, operation: arrival)
            unapplied[id] = nil
        } catch {
            // Nobody waits for this result, so the Log says it. The change stays noted as not applied: the next save retries.
            if !Self.isCancellation(error) {
                note(.failed(Self.map(error)))
                republish()
            }
        }
    }

    func prime() async {
        guard records == nil || observer == nil else { return }
        await acquire()
        defer { release() }
        try? await loadIfNeeded()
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
        attempts[id, default: 0] &+= 1
        if let index = records?.firstIndex(where: { $0.id == id }) {
            records?[index].status = event.status
        }
        // A tunnel that has gone down reads the saved profile when it next connects.
        if event.status == .disconnected || event.status == .invalid {
            unapplied[id] = nil; awaitingConnection.remove(id)
        } else if Self.isRunning(event.status), awaitingConnection.remove(id) != nil {
            Task { [weak self] in await self?.applyAwaited(id) }
        }
        // A tunnel that never came up leaves its reason with the system, not in the status.
        if previous == .connecting, event.status == .disconnected {
            let system = system, attempt = attempts[id]
            Task { [weak self] in
                if let reason = await system.lastDisconnectReason(id) {
                    await self?.reportStartFailure(id, reason: reason, of: attempt)
                }
            }
        }
        report(event.status, of: id)
    }

    /// Moves the report to the manager that holds it now (`receive`).
    private func report(_ status: VPNStatus, of id: UUID) {
        if VPNManagerRecord.isLive(status) {
            // An established session only ever reasserts: one seen coming up again is a new one.
            let continuing = published.map {
                $0.manager == id && (restarting == id
                    || VPNManagerRecord.isLive($0.status) && !(Self.isRunning($0.status) && status == .connecting))
            } ?? false
            if !continuing {
                generation = generation.next()
            }
            focus = id
            publish(status, for: id)
        } else if focus == id {
            let next = statuses.filter { $0.key != id && VPNManagerRecord.isLive($0.value) }.min { $0.key.uuidString < $1.key.uuidString }
            if status != .disconnecting, let next {
                generation = generation.next(); focus = next.key
                publish(next.value, for: next.key)
            } else {
                publish(status, for: id)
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
        retire(allBut: Set(loaded.map(\.id)))
    }

    /// A manager that a successful load no longer lists is gone: nothing more of it is reported or waited for, and the report
    /// moves to another manager that is up, or says idle.
    private func retire(allBut present: Set<UUID>) {
        for id in profileIDs.keys.filter({ !present.contains($0) }) {
            profileIDs[id] = nil; statuses[id] = nil; unapplied[id] = nil
            awaitingConnection.remove(id)
            attempts[id, default: 0] &+= 1
        }
        guard let gone = focus, !present.contains(gone) else { return }
        focus = nil; published = nil; providerReport = nil
        if let next = Self.preferred(records ?? []) {
            generation = generation.next(); focus = next.id
            publish(next.status, for: next.id)
        } else {
            hub.publish(composed(.disconnected))
        }
    }

    func find(_ id: UUID) -> VPNManagerRecord? {
        records?.first { $0.configuration.profileID == id }
    }

    /// Saves what `change` makes of the tunnel's record (nil when it has none) and returns what was saved. A failed save is tried
    /// once more, on the record the system holds by then: `change` runs again on it, so a selection, an edit or a deletion made
    /// meanwhile is never undone with fields of the older record.
    @discardableResult
    func write(_ id: UUID, _ change: (VPNManagerRecord?) throws -> VPNManagerRecord) async throws -> VPNManagerRecord {
        var desired = try change(find(id))
        if !failedWrite, records?.contains(desired) == true {
            return desired
        }
        var retried = false
        while true {
            do {
                try await system.save(desired)
            } catch {
                failedWrite = true; records = nil
                // A refused permission prompt is final: a second save would only ask again.
                guard !retried, (error as? TunnelError) != .permissionDenied else { throw error }
                retried = true
                // Never reuse a manager mutated by the failed save. The adapter replaces its objects on load.
                try await reload()
                desired = try change(find(id))
                continue
            }
            // The system accepted the save: it stands whatever the follow-up read does. A failed read only drops the cache,
            // so the next gated operation reads again.
            failedWrite = false
            do { try await reload() } catch { records = nil }
            return desired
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
