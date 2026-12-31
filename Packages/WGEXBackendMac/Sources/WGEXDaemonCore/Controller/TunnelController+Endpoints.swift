// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXEngineInterface
import WGEXPolicy

/// The endpoint and the handshake of each peer, judged peer by peer: one silent server is tried at its other addresses and
/// looked for again, while the servers that answer keep their addresses, their sessions and the tunnel's connected rules.
extension TunnelController {
    /// Two WireGuard retry intervals (RekeyTimeout, 5 s): a peer asked this long ago that has not answered does not answer there.
    package static let handshakeWait = Duration.seconds(10)

    /// The longest pause before a silent server is looked for again: while the tunnel is down, and while another server answers.
    private static let retryLimits = (down: 60, carrying: 600)

    /// Silent peers whose ten seconds are over and that no pending retry starts again. While another server answers, only a
    /// peer that was asked, or that the engine found unanswered, counts: one that sent nothing is quiet, not lost.
    private var overduePeers: [PublicKey] {
        rotation.silentPeers.filter { peer in
            guard rotation.retryTask == nil || !rotation.exhausted.contains(peer),
                  let since = rotation.askedAt[peer] ?? (rotation.answered ? nil : rotation.attemptStarted) else { return false }
            return clock.now - since >= Self.handshakeWait
        }
    }

    /// An active tunnel with a server that answers: its traffic goes on while the daemon looks for a silent one.
    private func carriesTraffic(_ generation: Generation) -> Bool {
        guard case .active = snapshot.phase else { return false }
        return rotation.answered && resource(generation).identity != nil
    }

    // MARK: - Refresh

    public func refreshEndpoints(generation: Generation) async throws {
        try await refreshEndpoints(generation: generation, retry: false)
    }

    private func refreshEndpoints(generation: Generation, retry: Bool) async throws {
        // A retry waits for the slot first: that wait ignores cancellation, and `maintenance` would take whatever
        // generation it finds afterwards. A stale or cancelled retry must not reach it.
        if retry {
            await drainLifecycle()
        }
        try check(generation)
        do {
            try await maintenance { controller, epoch in
                try await controller.performRefreshEndpoints(generation: epoch, retry: retry)
            }
        } catch { await consumeEngineFailure(error, generation: generation); throw error }
    }

    /// Resolves the endpoints again after a path change, or as the retry of peers that ran out of addresses.
    package func performRefreshEndpoints(generation: Generation, retry: Bool = false) async throws {
        guard let intended, let engine = engines[generation] else { return }
        try check(generation)
        rotation.refreshPending = true
        let previous = rotation, before = endpointAddresses
        let carrying = retry && carriesTraffic(generation)
        if !carrying {
            // A new primary/service may have different resolvers. Permit bound root DNS there before querying it.
            try await applyPolicy(.connecting(resolvers: underlay.resolvers, endpoints: before), generation: generation)
        }
        await ports.resolver.invalidate()
        let registration = try await registry.profile(intended.profileID, connectionUID: intended.ownerUID)
        let resolved = try await freshCandidates(registration.profile, carrying: carrying, generation: generation)
        // Before anything uses the new addresses: a name must not exclude one of them (docs/protection-semantics.md).
        try await releaseServerAnswers(registration.profile, candidates: resolved, generation: generation)
        if !carrying {
            // Network change and reconnect re-resolve excluded host names and re-carve the tunnel routes (DEC-087).
            try await refreshExclusions(registration.profile, candidates: resolved, generation: generation)
        }
        let moved = adoptCandidates(resolved)
        // The packet filter knows every candidate before the engine sends to it.
        if !carrying {
            try await applyPolicy(.connecting(resolvers: underlay.resolvers, endpoints: endpointAddresses), generation: generation)
        } else if endpointAddresses != before, let identity = resource(generation).identity {
            try await applyPolicy(.connected(interfaceName: identity.name, endpoints: endpointAddresses), generation: generation)
        }
        // New answers can move an endpoint under or out of the tunnel's routes: the scoped halves follow before the engine
        // sends to them (M04-T43 review); unchanged candidates touch no route.
        try await followEndpointRoutes(registration.profile, generation: generation)
        try await moveEndpoints(of: moved, engine: engine, previous: previous, profile: registration.profile, generation: generation)
        if !carrying {
            try await publishRefreshed(engine: engine, generation: generation)
        }
        let restarted = Set(moved)
        let asked = retry ? moved : moved + rotation.silentPeers.filter { !restarted.contains($0) && !askedRecently($0) }
        try await requestHandshakes(with: asked, engine: engine, generation: generation)
        if !retry {
            rotation.retryTask?.cancel()
        }
        rotation.retryTask = nil; rotation.refreshPending = false
        rotation.attemptStarted = clock.now
    }

    /// The new candidates. While another server answers only the silent peers are looked up, and a failed lookup keeps what
    /// they had: neither may disturb the tunnel that works.
    private func freshCandidates(
        _ profile: TunnelProfile, carrying: Bool, generation: Generation,
    ) async throws -> [PublicKey: [Endpoint]] {
        guard carrying else {
            let resolved = try await resolve(profile, generation: generation)
            try check(generation)
            return resolved
        }
        var silent = profile
        silent.peers.removeAll { rotation.handshakePeers.contains($0.publicKey) }
        let found = try? await resolve(silent, generation: generation)
        try check(generation)
        snapshot.recoveryFailureReason = nil; rotation.awaitingIPv6 = false
        return rotation.candidates.merging(found ?? [:]) { _, fresh in fresh }
    }

    /// Takes new candidates peer by peer and returns the peers that start again at their first address. An address in use that
    /// is still offered stays selected and keeps its handshake, in whatever order the answers came; only a peer whose address
    /// is gone, or that had run out of addresses, starts again.
    private func adoptCandidates(_ resolved: [PublicKey: [Endpoint]]) -> [PublicKey] {
        let selected = selectedEndpoints, exhausted = rotation.exhausted
        var moved: [PublicKey] = []
        for (peer, values) in resolved {
            if !exhausted.contains(peer), let current = selected[peer], let index = values.firstIndex(of: current) {
                rotation.indices[peer] = index
            } else {
                rotation.indices[peer] = 0; rotation.handshakePeers.remove(peer); moved.append(peer)
            }
        }
        // A peer with no address left on this network cannot vouch for the tunnel any more.
        let gone = Set(rotation.candidates.keys).subtracting(resolved.keys)
        rotation.handshakePeers.subtract(gone)
        for peer in gone {
            rotation.indices.removeValue(forKey: peer); rotation.askedAt.removeValue(forKey: peer)
        }
        rotation.candidates = resolved; rotation.exhausted = []
        return moved
    }

    /// Hands the engine the addresses of the peers that moved; the others keep theirs, a roamed one included.
    private func moveEndpoints(
        of moved: [PublicKey], engine: any EngineControlling, previous: EndpointRotationState, profile: TunnelProfile,
        generation: Generation,
    ) async throws {
        guard !moved.isEmpty else { return }
        let restarted = Set(moved)
        do { try await engine.updateEndpoints(selectedEndpoints.filter { restarted.contains($0.key) }) }
        catch {
            if generation == self.generation, error == .config {
                rotation.candidates = previous.candidates; rotation.indices = previous.indices; rotation.hosts = previous.hosts
                rotation.handshakePeers = previous.handshakePeers; rotation.askedAt = previous.askedAt
                rotation.exhausted = previous.exhausted
                try? await followEndpointRoutes(profile, generation: generation)
            }
            throw error
        }
        try check(generation)
    }

    /// The state after a refresh under the connecting rules: active again when a server still answers, else reasserting.
    private func publishRefreshed(engine: any EngineControlling, generation: Generation) async throws {
        guard rotation.answered, let identity = resource(generation).identity else {
            transition(.reasserting(generation, reason: .endpointRotation), protection: .blocked)
            return
        }
        try await applyPolicy(.connected(interfaceName: identity.name, endpoints: endpointAddresses), generation: generation)
        try await verifyOffActor(ProtectionExpectation(
            resources: resource(generation), policy: journal.snapshot().pfPolicy, engine: engine,
        ))
        try await verifyPolicy(refresh: false)
        try check(generation)
        transition(.active(generation), protection: .protected)
    }

    /// The scoped halves for the current candidates on the same canary (`reconcileUnderlayRoutes`), once routes exist.
    private func followEndpointRoutes(_ profile: TunnelProfile, generation: Generation) async throws {
        guard let identity = resource(generation).identity else { return }
        try await reconcileUnderlayRoutes(profile, identity: identity, underlayChanged: false, epoch: generation)
        try await reconcileLocalRoute(generation: generation)
        try await reconcileIPv6Halves(profile, identity: identity, generation: generation)
    }

    // MARK: - Rotation

    /// Advances each overdue peer to its next address, and backs off the ones that have none left. The tunnel leaves the
    /// connected state only when no server answers.
    package func rotateOverduePeers(engine: any EngineControlling, epoch: Generation) async throws {
        let overdue = overduePeers
        guard !overdue.isEmpty else { return }
        let previousIndices = rotation.indices
        let advanced = overdue.filter { (rotation.indices[$0] ?? 0) + 1 < (rotation.candidates[$0]?.count ?? 0) }
        let advancing = Set(advanced)
        let step: DaemonStep = advanced.isEmpty ? .retryBackoff : .rotateCandidate
        try await checkpoint(step, generation: generation)
        if !carriesTraffic(generation) {
            try await applyPolicy(.connecting(resolvers: underlay.resolvers, endpoints: endpointAddresses), generation: generation)
            transition(.reasserting(generation, reason: .endpointRotation), protection: .blocked)
        }
        if !advanced.isEmpty {
            for peer in advanced {
                rotation.indices[peer, default: 0] += 1
            }
            do { try await engine.updateEndpoints(selectedEndpoints.filter { advancing.contains($0.key) }) }
            catch {
                if epoch == generation, error == .config {
                    rotation.indices = previousIndices
                }
                throw error
            }
            try await requestHandshakes(with: advanced, engine: engine, generation: generation)
        }
        if advanced.count < overdue.count {
            rotation.exhausted.formUnion(overdue.filter { !advancing.contains($0) })
            if rotation.retryTask == nil {
                scheduleRetry(generation)
            }
        }
        try check(generation); try entry(step, .didApply, generation: generation)
    }

    private func scheduleRetry(_ generation: Generation) {
        let limit = rotation.answered ? Self.retryLimits.carrying : Self.retryLimits.down
        let delay = min(limit, rotation.backoffSeconds); rotation.backoffSeconds = min(limit, delay * 2)
        rotation.retryTask = Task { [weak self, clock] in
            do {
                try await clock.sleep(for: .seconds(delay))
                try Task.checkCancellation()
                try await self?.refreshEndpoints(generation: generation, retry: true)
            } catch {
                if !Task.isCancelled {
                    await self?.retryFailed(generation)
                }
            }
        }
    }

    private func retryFailed(_ generation: Generation) {
        guard generation == self.generation else { return }
        rotation.retryTask = nil
        scheduleRetry(generation)
    }

    // MARK: - Handshakes

    /// Asks each of these peers for a handshake with the endpoint just selected. The connecting rules let no app traffic reach
    /// the engine, which stops retrying by itself after about two minutes, so without this a tunnel with no keepalive would
    /// never reconnect. The sessions of the other peers go on. Only a closed device ends the attempt; after any other failure
    /// the next rotation or retry asks again.
    package func requestHandshakes(with peers: [PublicKey], engine: any EngineControlling, generation: Generation) async throws {
        for peer in peers {
            do { try await engine.forceHandshake(with: peer) }
            catch EngineError.deviceClosed { throw EngineError.deviceClosed }
            catch { /* The next attempt asks again. */ }
            try check(generation)
            rotation.askedAt[peer] = clock.now
        }
    }

    /// The first question of a tunnel that just came up, to the servers nothing was sent to yet: without it a quiet tunnel
    /// would learn only from its first traffic whether they answer. A peer that already sent something has started its own
    /// handshake, and a second one right behind it would be dropped by the server and cost five seconds.
    package func askQuietPeers(_ engine: any EngineControlling, generation: Generation) async {
        guard let peers = try? await engine.statistics().peers, generation == self.generation else { return }
        let quiet = peers.filter { $0.txBytes == 0 && $0.lastHandshake == nil && rotation.candidates[$0.publicKey] != nil }
        try? await requestHandshakes(with: quiet.map(\.publicKey), engine: engine, generation: generation)
    }

    /// Forgets every handshake after a sleep: each peer is asked again, and its ten seconds start now.
    package func doubtEveryPeer() {
        stopLookingForPeers()
        rotation.handshakePeers = []; rotation.attemptStarted = clock.now
        for peer in rotation.candidates.keys {
            rotation.askedAt[peer] = clock.now
        }
    }

    /// A network that came back: the peers that fell silent while it was away have to answer on it before they count again. The
    /// endpoint refresh that follows finds them silent and not asked lately, and asks them.
    package func forgetSilentPeers(_ requests: [HealthEvaluation.Request]) {
        for request in requests {
            switch request {
            case .forceHandshake:
                rotation.handshakePeers = []; rotation.askedAt = [:]
            case let .forceHandshakeWith(peer):
                rotation.handshakePeers.remove(peer); rotation.askedAt.removeValue(forKey: peer)
            }
        }
    }

    /// Ends a pending back-off, so that the peers it was for are tried again with the rest.
    package func stopLookingForPeers() {
        rotation.retryTask?.cancel(); rotation.retryTask = nil
        rotation.exhausted = []; rotation.backoffSeconds = 5
    }

    /// Asked within WireGuard's own retry interval: its next attempt is on the way.
    package func askedRecently(_ peer: PublicKey) -> Bool {
        rotation.askedAt[peer].map { clock.now - $0 < .seconds(5) } ?? false
    }
}
