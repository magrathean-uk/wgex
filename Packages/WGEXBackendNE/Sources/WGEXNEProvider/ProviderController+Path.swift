// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

import Foundation
import WGEXCore
import WGEXEngineInterface

/// One lookup of the endpoints on one path, bound to the tunnel run that asked for it.
internal struct PathLookup: Sendable {
    /// Its number among all lookups; only the latest one may act, because a tunnel can return to a path it has left.
    internal let request: UInt64
    internal let path: ProviderPath
    internal let generation: Generation
    internal let profile: TunnelProfile
}

/// A change of network: the endpoints are looked up on the new path and the sockets move to it. A lookup that fails, or
/// that leaves a peer without an address, is repeated until every endpoint is known.
public extension ProviderController {
    /// The lifecycle lock is held only to read and to apply; the resolve between them runs unlocked so stop, sleep and
    /// wake never queue behind it. A result is applied only if the generation and the path are unchanged and no
    /// newer lookup was asked for (ENGINE-08).
    func pathChanged(_ next: ProviderPath) async throws {
        guard isActive, let lookup = await beginPathChange(next) else { return }
        try await resolvePath(lookup)
    }

    /// Fixed log text for a path change that did not apply; nil when a stop or a newer path cancelled the resolve, which is
    /// not a failure. No endpoint or key material is ever included.
    package static func pathChangeFailureLog(_ error: any Error, taskCancelled: Bool) -> String? {
        isCancellation(error, taskCancelled: taskCancelled) ? nil : "Path change not applied: endpoint resolution failed"
    }
}

internal extension ProviderController {
    /// The path stream's entry. It returns as soon as the lookup has been started, so a newer path is read at once and
    /// replaces a lookup that still waits for the network that was just left.
    func takePath(_ next: ProviderPath, generation current: Generation) async {
        guard let lookup = await beginPathChange(next, of: current) else { return }
        startLookup(lookup)
    }

    /// Repeats the lookup that is still owed on the current path, on a timer or because a peer has gone silent.
    func retryLookup(generation current: Generation) async {
        await acquire()
        defer { release() }
        guard isActive, current == generation, !sleeping else { return }
        lookUpAgain()
    }

    /// Callers hold the lifecycle lock.
    func lookUpAgain() {
        guard path.satisfied, unresolvedPath == path, let profile else { return }
        retryTask?.cancel(); retryTask = nil
        unresolvedPath = nil
        startLookup(newLookup(on: path, profile: profile))
    }

    /// Forgets the lookup under way and everything still owed. Callers hold the lifecycle lock.
    func cancelLookups() {
        lookupTask?.cancel(); lookupTask = nil
        retryTask?.cancel(); retryTask = nil
        unresolvedPath = nil; missingEndpoints = nil; failedLookups = 0
    }
}

private extension ProviderController {
    /// The wait before each further lookup on the same path, in seconds; the last one repeats.
    static let retryDelays: [TimeInterval] = [2, 4, 8, 16, 32, 64, 128, 256, 300]

    static func isCancellation(_ error: any Error, taskCancelled: Bool) -> Bool {
        taskCancelled || error is CancellationError || (error as? TunnelError) == .cancelled
    }

    func startLookup(_ lookup: PathLookup) {
        lookupTask?.cancel()
        lookupTask = Task { [weak self] in
            guard let self else { return }
            await runLookup(lookup)
        }
    }

    func runLookup(_ lookup: PathLookup) async {
        do { try await resolvePath(lookup) }
        catch {
            if let message = Self.pathChangeFailureLog(error, taskCancelled: Task.isCancelled) {
                pathFailureLog(message)
                log(message)
            }
        }
    }

    /// Records the path and says which lookup it needs; nil when nothing has changed or there is no network. `current` is
    /// the run whose monitor saw the path: one that waited through a reload is older than what the new monitor says.
    func beginPathChange(_ next: ProviderPath, of current: Generation? = nil) async -> PathLookup? {
        await acquire()
        defer { release() }
        guard isActive, current == nil || current == generation, let engine, let profile else { return nil }
        let previous = path
        path = next
        guard next.satisfied else {
            if previous.satisfied {
                log("Path unsatisfied")
            }
            cancelLookups()
            await unbindSockets(engine)
            return nil
        }
        guard previous != next || unresolvedPath == next else { return nil }
        if previous != next {
            cancelLookups()
        }
        retryTask?.cancel(); retryTask = nil
        unresolvedPath = nil
        log("Path changed: interface \(next.interfaceIndex.map(String.init) ?? "default")")
        return newLookup(on: next, profile: profile)
    }

    /// The lookup that replaces every earlier one. Callers hold the lifecycle lock.
    func newLookup(on path: ProviderPath, profile: TunnelProfile) -> PathLookup {
        latestLookup &+= 1
        return PathLookup(request: latestLookup, path: path, generation: generation, profile: profile)
    }

    /// Without a network the interface the sockets were bound to may be gone. Binding them to none replaces a rebind that
    /// still retries on it.
    func unbindSockets(_ engine: any EngineControlling) async {
        guard boundInterface != nil else { return }
        do {
            try await bindSockets(engine, to: nil)
        } catch {
            await fail(error)
        }
    }

    func resolvePath(_ lookup: PathLookup) async throws {
        let resolver = resolver, profile = lookup.profile, interfaceIndex = lookup.path.interfaceIndex
        let found: EndpointResolution
        do {
            found = try await withProviderDeadlineValue(clock: clock, seconds: 10) {
                try await resolver.resolveAvailable(profile, interfaceIndex: interfaceIndex)
            }
        } catch {
            if !Self.isCancellation(error, taskCancelled: Task.isCancelled) {
                await applyFailedLookup(lookup)
            }
            throw error
        }
        await apply(found, of: lookup)
    }

    /// Whether the lookup is the latest one and still belongs to this run of the tunnel and to the network it is on.
    func isCurrent(_ lookup: PathLookup) -> Bool {
        isActive && lookup.request == latestLookup && lookup.generation == generation && lookup.path == path
    }

    /// Moves the endpoints and the sockets, then asks for the handshake that ends the reassert: with a session that is
    /// still valid WireGuard would not start one, and the tunnel would say it is reconnecting although it works.
    ///
    /// A repeated lookup applies only what the one before it left out. The sockets are already on this network, and only
    /// the peers just found are asked for a handshake, so the others keep their sessions and nothing reasserts.
    func apply(_ found: EndpointResolution, of lookup: PathLookup) async {
        await acquire()
        defer { release() }
        guard isCurrent(lookup), let engine else { return }
        let owed = missingEndpoints
        let endpoints = found.endpoints.filter { owed?.contains($0.key) ?? true }
        let missing = owed.map { found.unresolved.intersection($0) } ?? found.unresolved
        missingEndpoints = missing.isEmpty ? nil : missing
        do {
            if owed == nil {
                await beginReasserting(.pathChanged)
                try await engine.updateEndpoints(endpoints)
                try await bindSockets(engine, to: lookup.path.interfaceIndex)
                try await engine.forceHandshake()
            } else if !endpoints.isEmpty {
                try await engine.updateEndpoints(endpoints)
                for peer in endpoints.keys {
                    try await engine.forceHandshake(with: peer)
                }
            }
        } catch {
            await fail(error)
            return
        }
        if missing.isEmpty {
            failedLookups = 0
        } else {
            log("Endpoint lookup incomplete: \(missing.count) without an address")
            scheduleRetry()
        }
    }

    /// A failed or timed-out resolve still moves the sockets to the new interface, as the official app does. No endpoint
    /// update and no reassert, since nothing new was learned; the lookup is repeated.
    func applyFailedLookup(_ lookup: PathLookup) async {
        await acquire()
        defer { release() }
        guard isCurrent(lookup), let engine else { return }
        if failedLookups == 0 {
            do {
                try await bindSockets(engine, to: lookup.path.interfaceIndex)
            } catch {
                await fail(error)
                return
            }
        }
        scheduleRetry()
    }

    /// Callers hold the lifecycle lock.
    func scheduleRetry() {
        unresolvedPath = path
        let delay = Self.retryDelays[min(failedLookups, Self.retryDelays.count - 1)]
        failedLookups += 1
        retryTask?.cancel(); retryTask = nil
        guard !sleeping else { return }
        let deadline = clock.continuousNow + delay
        let clock = clock
        let current = generation
        retryTask = Task { [weak self] in
            do {
                try await clock.sleep(until: deadline)
                await self?.retryLookup(generation: current)
            } catch { /* A newer path, sleep or teardown ended the wait. */ }
        }
    }
}
