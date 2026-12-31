// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import Synchronization
import WGEXCore
import WGEXDaemonProtocol
import WGEXEngineInterface
import WGEXPolicy

public extension TunnelController {
    /// `connectionUID` and expected generation are metadata from the authenticated XPC connection.
    /// An omitted generation means a fresh user intent, including a concurrent app/CLI request.
    /// `origin` is `.onDemand` only for the on-demand coordinator's starts (ADR-030); it keeps the console observation.
    func start(
        profileID: UUID, connectionUID: UInt32, secrets bundle: consuming SecretBundle? = nil,
        transport: TransportID? = nil, expectedGeneration: Generation? = nil, origin: IntentOrigin = .manual,
    ) async throws -> Generation {
        // Copied before the admission (no suspension): the payload crosses the command's closure; `performStart` wipes it.
        let payload = try Self.pendingSecrets(consume bundle)
        return try await withCommand(origin == .onDemand ? .onDemandStart : .start, profile: profileID, input: false) { admission in
            try await prepareStart(admission, profileID: profileID)
            return try await start(
                profileID: profileID, connectionUID: connectionUID, payload: payload, transport: transport,
                expectedGeneration: expectedGeneration, origin: origin, admission: admission,
            )
        }
    }

    @discardableResult
    func stop(
        profileID: UUID, connectionUID: UInt32, reason: StopReason = .userRequested,
        expectedGeneration: Generation? = nil,
    ) async throws -> Generation {
        try await withCommand(.stop, profile: profileID, input: false) { admission in
            try await stop(
                profileID: profileID, connectionUID: connectionUID, reason: reason,
                expectedGeneration: expectedGeneration, retainingSecrets: false, admission: admission, preemptible: true,
            )
        }
    }
}

internal extension TunnelController {
    /// The start behind the public `start`, after `prepareStart`. Nothing is held across its awaits; the registration read
    /// and a manual start's claim are one registry commit under the start's admission, and the reservation is the intent's
    /// compare-and-set (`reserve(intent:by:)`). An on-demand start passes its `ticket`, re-checked with no suspension
    /// before `reserve`.
    func start(
        profileID: UUID, connectionUID: UInt32, secrets bundle: consuming SecretBundle?, transport: TransportID?,
        expectedGeneration: Generation?, origin: IntentOrigin, admission: borrowing Admission, restarting: TunnelIntent? = nil,
        ticket: OnDemandTicket? = nil,
    ) async throws -> Generation {
        let payload = try Self.pendingSecrets(consume bundle)
        return try await start(
            profileID: profileID, connectionUID: connectionUID, payload: payload, transport: transport,
            expectedGeneration: expectedGeneration, origin: origin, admission: admission, restarting: restarting, ticket: ticket,
        )
    }

    func start(
        profileID: UUID, connectionUID: UInt32, payload: PendingDaemonSecrets?, transport: TransportID?,
        expectedGeneration: Generation?, origin: IntentOrigin, admission: borrowing Admission, restarting: TunnelIntent? = nil,
        ticket: OnDemandTicket? = nil,
    ) async throws -> Generation {
        guard acceptingRequests else { throw DaemonFailure.controllerRecoveryRequired }
        // A manual start is a newer claim: the on-demand release the profile was owed goes before it reserves.
        let record = try await registry.registrationForStart(
            profileID, connectionUID: connectionUID, claiming: origin == .manual, admission: admission,
        )
        guard acceptingRequests else { throw DaemonFailure.controllerRecoveryRequired }
        var registration = record.registration
        if let transport {
            guard let selected = registration.profile.transport.candidates.first(where: { $0.id == transport }) else {
                throw DaemonFailure.controllerInvalidConfiguration
            }
            registration.profile.transport.candidates.removeAll { $0.id == transport }
            registration.profile.transport.candidates.insert(selected, at: 0)
        }
        let prepared = registration
        try await awaitStopInFlight()
        guard acceptingRequests, !needsRecovery else { throw DaemonFailure.controllerRecoveryRequired }
        try checkExpected(expectedGeneration)
        guard intended == nil || intended?.profileID == profileID else { throw DaemonFailure.controllerAnotherTunnelActive }
        try requireCurrentStart(admission, profileID: profileID, restarting: restarting)
        if let ticket {
            try requireCurrentOnDemandAction(ticket)
        }
        let intent = TunnelIntent(profileID: profileID, ownerUID: record.ownerUID, origin: origin)
        let allocated = try reserve(intent: intent, by: admission)
        if origin == .manual || !consoleSnapshotReceived {
            loginModel = LoginSessionMonitorModel(consoleUID: record.ownerUID); consoleSnapshotReceived = true
        }
        let previous = operation
        previous?.cancel(); cancelBackgroundWork()
        let task = Task { [self] in
            if let previous {
                _ = await previous.result
            }
            try check(allocated)
            try await performStart(prepared, payload: payload, generation: allocated)
        }
        operation = task
        try await awaitOperation(task, generation: allocated)
        // A committed ordinary start (the app's, the API's or on-demand's) supersedes the last trial's reported outcome. A
        // cutover's own start and an automatic restart do not: the trial may be confirmed before this start resumes.
        if admission.kind != .cutover, admission.kind != .restart {
            dropFinishedCutoverOutcome()
        }
        return allocated
    }
}

package extension TunnelController {
    func performStart(_ registration: DaemonProfile, payload: PendingDaemonSecrets?, generation: Generation) async throws {
        defer { payload?.wipe() }
        try await requireSecureInstall()
        let hookBudget = makeHookBudget()
        do {
            // The tunnel this start replaces gets its down hooks around the undo, as a stop runs them. Its own rules stay loaded
            // meanwhile.
            if owesDownHooks {
                transition(.preparing(generation), protection: snapshot.protection == .blocked ? .blocked : .unknown)
                await runDownHooks(.preDown, budget: hookBudget); try check(generation)
            }
            // What stood against the last session's claims goes here; what the blocking load finds now stays.
            clearPolicyFailure(doubts: true)
            // Before undo, validation or the secrets wait: the blocking rules of a tunnel whose kill switch is on.
            try await blockBeforeStart(registration.profile, generation: generation)
            // A completed older connection is drained too; an in-flight predecessor already undid itself.
            for old in journal.snapshot().resources
                where old.generation != generation
            {
                try await undo(old.generation); try check(generation)
            }
            await runDownHooks(.postDown, budget: hookBudget); try check(generation)
            hookSession = nil
            clearPolicyFailure()
            snapshot.health = .idle // The last session's handshake says nothing about this one's server.
            snapshot.localNetworkOverlaps = []
            transition(.preparing(generation), protection: snapshot.protection == .blocked ? .blocked : .unknown)
            try await checkpoint(.validateSecrets, generation: generation)
            try ProfileRegistry.validate(registration)
            let profile = registration.profile
            guard profile.transport.candidates.allSatisfy({ $0.spec == .udp }) else { throw DaemonFailure.controllerInvalidConfiguration }
            snapshot.transport = profile.transport.candidates.first?.id
            try await ports.policy.configureProfile(profile)
            policyProfileID = profile.id; policyProfile = profile
            exclusionState = ExclusionResolutionState(
                profileID: profile.id, literal: profile.exclusions.effectiveRanges(), ports: profile.exclusions.ports,
            )
            let parsed = try await obtainSecrets(payload, registration: registration)
            try check(generation)
            try updateResource(GenerationResources(generation: generation), generation: generation)
            try entry(.validateSecrets, .didApply, generation: generation)

            try await prepareEndpoints(profile, generation: generation)
            let created = try await startEngine(profile, parsed: parsed, generation: generation, hookBudget: hookBudget)

            try await configureNetwork(profile, identity: created.identity, engine: created.engine, generation: generation)
            try await verifyAndCommit(created, generation: generation)
            await runPostUpHooks(profile, interface: created.identity.name, generation: generation, budget: hookBudget)
        } catch {
            throw await failStart(error, generation: generation)
        }
    }

    /// Undoes a failed start and publishes the failed phase; returns the error to rethrow.
    func failStart(
        _ failure: any Error, generation: Generation, cleanupGeneration: Generation? = nil,
        retiredEngine: any EngineControlling? = nil,
    ) async -> any Error {
        #if WGEX_LAB_BUILD
            DaemonDiagnostics.log(failure, context: "start")
            if let last = journal.snapshot().entries.last(where: { $0.generation == generation }), last.action == .willApply {
                DaemonDiagnostics.stepFailed(.start, step: last.step)
            }
        #endif
        guard !abandonedGenerations.contains(generation) else {
            await retiredEngine?.shutdown()
            return DaemonFailure.controllerOperationFailed
        }
        let failedNote = snapshot.protectionNote
        let cleanup = cleanupGeneration ?? generation
        let engineFailure = Self.engineFailure(failure)
        // The closed device alone (or the fatal event that retired the handle) leaves nothing to take down.
        let closed = (failure as? EngineError).map { $0 == .deviceClosed } ?? (engineFailure != nil)
        // A fatal handle must never receive down/configuration while the existing rollback path drains resources.
        let retired = retiredEngine ?? (closed ? engines.removeValue(forKey: cleanup) : nil)
        do {
            if closed {
                try journal.mutate(generation: generation) { $0.captiveWindow = nil }
            }
            try await undo(cleanup)
        } catch {
            #if WGEX_LAB_BUILD
                DaemonDiagnostics.log(error, context: "undo after failed start")
            #endif
            await retired?.shutdown()
            if generation == self.generation {
                transition(
                    .failed(engineFailure ?? .backendUnavailable, blockedByPolicy: false, needsSecrets: false),
                    protection: .unknown,
                )
            }
            return DaemonFailure.controllerOperationFailed
        }
        await retired?.shutdown()
        if generation == self.generation, failedNote == .verificationFailed || failedNote == .canaryFailed {
            snapshot.protectionNote = failedNote
        }
        await publishStartFailure(failure, engineFailure: engineFailure, generation: generation)
        return failure
    }

    /// The published form of an engine failure, with the engine's own code; nil for any other error.
    static func engineFailure(_ failure: any Error) -> TunnelError? {
        if let engine = failure as? EngineError {
            return .engine(code: engine.code)
        }
        if let tunnel = failure as? TunnelError, case .engine = tunnel {
            return tunnel
        }
        return nil
    }

    private func publishStartFailure(_ failure: any Error, engineFailure: TunnelError?, generation: Generation) async {
        if generation == self.generation {
            let missing = (failure as? DaemonFailure) == .controllerSecretsUnavailable
            // Another VPN's route is in the way: the failed phase says so, instead of a generic service failure.
            let otherVPN = (failure as? DaemonFailure)?.kind == .foreignRoute
            if snapshot.protectionNote != .ipv6Unavailable, (failure as? DaemonFailure)?.kind == .pfCanaryFailed {
                snapshot.protectionNote = .canaryFailed
            }
            let blocking = intended != nil || settings.lockdown
            // Measured when the engine failed; otherwise the loaded text is what the failed start left (S2).
            let word: ProtectionState = if !blocking {
                .unprotected
            } else if engineFailure != nil {
                await measuredBlockingProtection()
            } else {
                await ports.policy.blocksTraffic() ? .blocked : .unprotected
            }
            guard generation == self.generation else { return }
            if missing { await releaseFailureBlocks(generation: generation) }
            guard generation == self.generation else { return }
            let shown: ProtectionState = missing && !policyBlocksTraffic ? .unprotected : word
            transition(
                .failed(
                    engineFailure ?? (missing ? .secretsUnavailable : (otherVPN ? .anotherVPNActive : .backendUnavailable)),
                    blockedByPolicy: shown == .blocked,
                    needsSecrets: missing,
                ),
                protection: shown, measured: true,
            )
        }
    }

    private func prepareEndpoints(_ profile: TunnelProfile, generation: Generation) async throws {
        try await checkpoint(.blocking, generation: generation)
        try await acquireToken(generation)
        try await applyPolicy(.connecting(resolvers: underlay.resolvers, endpoints: []), generation: generation)
        try entry(.blocking, .didApply, generation: generation)

        try await checkpoint(.resolve, generation: generation)
        rotation.clearEndpoints()
        do { rotation.candidates = try await resolve(profile, generation: generation) }
        catch is CancellationError { throw CancellationError() }
        catch { throw DaemonFailure.startup(.resolverUnavailable) }
        rotation.indices = rotation.candidates.mapValues { _ in 0 }; rotation.backoffSeconds = 5
        try check(generation)
        // Excluded host names resolve on the physical resolvers before tunnel DNS applies; a failure only warns (DEC-087).
        try await resolveExclusions(profile, candidates: rotation.candidates, generation: generation)
        try entry(.resolve, .didApply, generation: generation)

        try await checkpoint(.allowEndpoints, generation: generation)
        try await applyPolicy(.connecting(resolvers: underlay.resolvers, endpoints: endpointAddresses), generation: generation)
        try entry(.allowEndpoints, .didApply, generation: generation)
    }

    private func startEngine(
        _ profile: TunnelProfile,
        parsed: borrowing ParsedSecrets,
        generation: Generation,
        hookBudget: HookBudget,
    ) async throws -> CreatedDaemonEngine {
        transition(.configuring(generation), protection: .blocked)
        try await checkpoint(.createEngine, generation: generation)
        // Off the actor: wgex_create and the utun it makes can block for as long as the host is slow. On return the
        // abandoned set and the generation are re-checked (here and by `check` below) before the engine is adopted.
        let engineConfiguration = EngineConfiguration(
            tun: .createUTun(mtu: Int32(profile.interface.mtu ?? 1280)),
            bindInterfaceIndexV4: underlay.socketV4, bindInterfaceIndexV6: underlay.socketV6,
        )
        let created = try await offActor(.createEngine) {
            try await OffActor.createEngine(ports.engineFactory, configuration: engineConfiguration, generation: generation)
        }
        if abandonedGenerations.contains(generation) {
            await created.engine.shutdown()
            throw DaemonFailure.journalStaleGeneration
        }
        engines[generation] = created.engine
        observeEvents(created.engine, generation: generation, profileID: profile.id)
        // A late return is retained for rollback even after a new generation was reserved.
        try journal.mutate(generation: nil) { document in
            var resource = document.resources.first { $0.generation == generation } ?? GenerationResources(generation: generation)
            resource.identity = created.identity
            document.resources.removeAll { $0.generation == generation }; document.resources.append(resource)
        }
        try check(generation)
        try entry(.createEngine, .didApply, generation: generation)
        // PreUp: the utun exists (its name is `%i`) but is neither configured nor up. A failure aborts the connect; the
        // engine and resources created so far are undone by `failStart`.
        try await runPreUpHooks(profile, interface: created.identity.name, generation: generation, budget: hookBudget)

        try await checkpoint(.configureEngine, generation: generation)
        var configured = profile
        for index in configured.peers.indices where rotation.candidates[configured.peers[index].publicKey] == nil {
            configured.peers[index].endpoint = nil
        }
        let configuration = try UAPIEncoder.fullConfiguration(configured, secrets: parsed, endpoints: selectedEndpoints)
        try await created.engine.setConfiguration(configuration)
        try check(generation); try entry(.configureEngine, .didApply, generation: generation)
        try await checkpoint(.engineUp, generation: generation)
        try await created.engine.up()
        try check(generation); try entry(.engineUp, .didApply, generation: generation)

        return created
    }

    private func verifyAndCommit(_ created: CreatedDaemonEngine, generation: Generation) async throws {
        try await checkpoint(.verify, generation: generation)
        try await verifyNetwork(ProtectionExpectation(
            resources: resource(generation), policy: journal.snapshot().pfPolicy, engine: created.engine,
        ))
        try check(generation); try entry(.verify, .didApply, generation: generation)
        try await checkpoint(.connected, generation: generation)
        try await applyPolicy(.connected(interfaceName: created.identity.name, endpoints: endpointAddresses), generation: generation)
        try await verifyNetwork(ProtectionExpectation(
            resources: resource(generation), policy: journal.snapshot().pfPolicy, engine: created.engine,
        ))
        try check(generation); try entry(.connected, .didApply, generation: generation)
        try await checkpoint(.killStates, generation: generation)
        // Policy apply owns transition-scoped kills; retain the established journal checkpoint.
        try check(generation); try entry(.killStates, .didApply, generation: generation)
        try await checkpoint(.commit, generation: generation)
        try entry(.commit, .didApply, generation: generation)
        // The last call to the engine: once the tunnel is published as active, nothing of its start is left to wait for.
        rotation.attemptStarted = clock.now
        await askQuietPeers(created.engine, generation: generation)
        try check(generation)
        // Always-on lockdown arms only once a server has answered this tunnel (S1): nothing above proves that one does, and a
        // bad key or an unreachable endpoint must not leave the Mac offline behind the app's back.
        lockdownAwaitsHandshake = armsLockdown(policyProfile) ? generation : nil
        health = .init(clock: ControllerHealthClock(clock: clock))
        snapshot.health.level = healthLevel(health.evaluate())
        transition(.active(generation), protection: .protected)
    }

    /// A supplied bundle is used for this start and published only while its registration is still current (`publishBundle`).
    private func obtainSecrets(_ payload: PendingDaemonSecrets?, registration: DaemonProfile) async throws -> ParsedSecrets {
        let profile = registration.profile
        if let payload {
            let bundle = try SecretsWireLayout.decode(payload.copy())
            let parsed = try Self.pack(bundle, profile: profile) // Check key identity and reference completeness before publication.
            _ = try await publishBundle(payload, for: registration)
            return parsed
        }
        return try await storedBundle(for: profile)
    }

    static func pack(_ bundle: borrowing SecretBundle, profile: TunnelProfile) throws -> ParsedSecrets {
        let privateKey = try PrivateKey(bytes: bundle.privateKey())
        guard try privateKey.publicKey() == profile.interface.publicKey,
              Set(bundle.presharedKeyPeers) == Set(profile.secrets.presharedKeys.keys),
              Set(bundle.carrierIDs) == Set(profile.secrets.carrierCredentials.keys)
        else { throw DaemonFailure.controllerInvalidConfiguration }
        var packed = try SecretBytes(zeroedCount: 32 * (1 + profile.secrets.presharedKeys.count))
        var references: [SecretRef: Range<Int>] = [profile.secrets.privateKey: 0 ..< 32]
        try bundle.privateKey().copyBytes(into: &packed, at: 0)
        var offset = 32
        for (peer, reference) in profile.secrets.presharedKeys.sorted(by: { $0.key.base64 < $1.key.base64 }) {
            guard let key = try bundle.presharedKey(for: peer) else { throw DaemonFailure.controllerInvalidConfiguration }
            try key.copyBytes(into: &packed, at: offset)
            references[reference] = offset ..< offset + 32; offset += 32
        }
        return try ParsedSecrets(bytes: packed, references: references)
    }

    private func configureNetwork(
        _ profile: TunnelProfile, identity: TunnelIdentity, engine: any EngineControlling, generation: Generation,
    ) async throws {
        try await checkpoint(.configureInterface, generation: generation)
        let planned = Self.routes(profile, interfaceName: identity.name, excluding: exclusionRanges(for: profile))
        var resources = resource(generation); resources.addresses = try Self.tunnelAddresses(profile, routes: planned)
        try updateResource(resources, generation: generation)
        try await configureOffActor(
            identity: identity, addresses: resources.addresses,
            mtu: UnderlayMonitorModel.mtu(override: profile.interface.mtu, underlay: underlayMTU, carrier: false),
            generation: generation,
        )
        // The actor was released during the ioctls: a superseded or abandoned generation goes no further.
        try check(generation)
        try await confirmOwnTunnel(identity, engine: engine, generation: generation)
        try check(generation); try entry(.configureInterface, .didApply, generation: generation)

        try await checkpoint(.installRoutes, generation: generation)
        let tunnelRoutes = await withoutLocalNetwork(planned, identity: identity)
        try check(generation)
        resources.canaryRoute = try await ports.routes.canaryRoute(underlay: underlay)?
            .withPortRoutes(needsScopedHalves(profile, routes: tunnelRoutes))
        // The scoped canary route goes in before the tunnel's routes: a later route failure must never leave the /1
        // routes without it, because the bound evaluation probe then has no route and blocking cannot be measured
        // (M1-19 D14, D15). The scoped halves (listed ports, DEC-126; covered endpoints, M04-T43) follow it.
        resources.routes = (resources.canaryRoute?.routes ?? []) + tunnelRoutes
        try updateResource(resources, generation: generation)
        try await ports.routes.install(resources.routes, generation: generation)
        try check(generation)
        try await reconcileLocalRoute(generation: generation)
        try await reconcileIPv6Halves(profile, identity: identity, generation: generation)
        try entry(.installRoutes, .didApply, generation: generation)

        try await checkpoint(.installDNS, generation: generation)
        resources = resource(generation)
        if let dns = networkDNS(profile) {
            resources.dns = dns; resources.dnsKey = DNSConfigurator.key(profileID: profile.id)
            try updateResource(resources, generation: generation)
            try await ports.dns.apply(dns, generation: generation)
        }
        try check(generation); try entry(.installDNS, .didApply, generation: generation)
    }

    /// The scoped /1 halves on the physical interface go in for a profile that lists local ports (DEC-126), so an app
    /// bound to that interface has a route there under the tunnel's routes (M08-T12; the packet filter passes only the
    /// listed ports), and for a tunnel whose own routes cover an IPv4 endpoint (M04-T43). The engine's sockets are bound
    /// to the physical interface, and under the tunnel's routes XNU finds no route for a bound socket unless one is scoped
    /// to that interface (M1-05 D4): an endpoint behind the router (not on link) got the connect's first exchange out,
    /// sent before installRoutes, and nothing after (EHOSTUNREACH before pf). Unbound traffic never uses a scoped route,
    /// so this is no endpoint escape.
    static func needsScopedHalves(_ profile: TunnelProfile, routes: [RouteSpec], endpoints: [Endpoint]) -> Bool {
        if !profile.exclusions.ports.isEmpty {
            return true
        }
        let covering = routes.compactMap { try? IPAddressRange("\($0.destination)/\($0.prefixLength)") }.filter { !$0.isIPv6 }
        return endpoints.contains { endpoint in
            guard let address = try? IPAddressRange(endpoint.host), !address.isIPv6 else { return false }
            return covering.contains { $0.contains(address) }
        }
    }

    /// `needsScopedHalves` for the resolved endpoints of the current start.
    func needsScopedHalves(_ profile: TunnelProfile, routes: [RouteSpec]) -> Bool {
        Self.needsScopedHalves(profile, routes: routes, endpoints: rotation.candidates.values.flatMap(\.self))
    }

    /// The IPv6 host address a utun carries when its profile routes IPv6 but has no IPv6 address: the same unique-local
    /// address the Network Extension backend assigns (NESettingsGenerator).
    static let ipv6RouteAddress = "fdf0:7765:7800::1/128"

    /// The profile's addresses, IPv6 ones as single hosts, plus `ipv6RouteAddress` when IPv6 routes would otherwise reach a
    /// utun without an IPv6 address. XNU answers RTM_ADD with ENETUNREACH when the AF_LINK gateway's interface has no address of the
    /// destination's family, which is what a v4-only full tunnel's blockOutside ::/1 and 8000::/1 hit (M1-19 D14). With a
    /// shorter IPv6 prefix macOS adds a route for that network by itself, without the daemon's mark, and the same network in
    /// AllowedIPs then meets it as a foreign route. AllowedIPs alone decide the routes, as they do for IPv4.
    static func tunnelAddresses(_ profile: TunnelProfile, routes: [RouteSpec]) throws -> [IPAddressRange] {
        let addresses = try profile.interface.addresses.map { try $0.isIPv6 ? IPAddressRange($0.address) : $0 }
        guard routes.contains(where: { $0.destination.contains(":") }), !addresses.contains(where: \.isIPv6) else { return addresses }
        return try addresses + [IPAddressRange(ipv6RouteAddress)]
    }

    func configureChangedUnderlay(_ profile: TunnelProfile, identity: TunnelIdentity) async throws {
        // The maintenance epoch is taken before the first await, so every resumption below is fenced against it.
        let epoch = generation
        // The tunnel transports both families even when its physical endpoint uses only IPv4.
        let resources = try await reconcileUnderlayRoutes(profile, identity: identity, underlayChanged: true, epoch: epoch)
        try await configureOffActor(
            identity: identity, addresses: resources.addresses,
            mtu: UnderlayMonitorModel.mtu(override: profile.interface.mtu, underlay: underlayMTU, carrier: false), generation: epoch,
        )
        try check(epoch)
        try await confirmOwnTunnel(identity, engine: engines[epoch], generation: epoch)
        if journal.snapshot().captiveWindow == nil {
            try await reconcileLocalRoute(generation: epoch)
            try await reconcileIPv6Halves(profile, identity: identity, generation: epoch)
            try await settleLocalNetworkRoutes(generation: epoch)
        }
        if let dns = resources.dns, journal.snapshot().captiveWindow == nil {
            try await ports.dns.apply(dns, generation: epoch)
            try check(epoch)
        }
    }

    /// Brings the owned underlay routes (the canary and its scoped halves) to what the underlay and the resolved endpoints
    /// need now, for an underlay change (`underlayChanged`: the canary is re-read from the underlay) and for an endpoint
    /// refresh (the same canary, the halves recomputed for the new candidates, M04-T43 review). Nothing changes, and no
    /// route is touched, while the record already matches or a captive window holds the routes. Gaining the halves on the
    /// same canary journals them and adds them with the canary left in place, so the engine's bound socket is never without
    /// a route. Any other change (a new canary, or dropping the halves) keeps the remove-then-install order: the route port
    /// removes the canary record's routes only together, so the canary cannot stay while its halves go.
    @discardableResult
    internal func reconcileUnderlayRoutes(
        _ profile: TunnelProfile, identity: TunnelIdentity, underlayChanged: Bool, epoch: Generation,
    ) async throws -> GenerationResources {
        var resources = resource(epoch)
        guard journal.snapshot().captiveWindow == nil else { return resources }
        let tunnelRoutes = Self.routes(profile, interfaceName: identity.name, excluding: exclusionRanges(for: profile))
        let halves = needsScopedHalves(profile, routes: tunnelRoutes)
        let next: OwnedCanaryRoute?
        if underlayChanged {
            let found = try await ports.routes.canaryRoute(underlay: underlay)?.withPortRoutes(halves)
            // On the same interface the IPv6 halves and the local route stay as they are; `reconcileIPv6Halves` and
            // `reconcileLocalRoute` then compare their own router and network.
            next = found?.identity == resources.canaryRoute?.identity
                ? found?.withIPv6Router(resources.canaryRoute?.ipv6Router).withLocalNetwork(resources.canaryRoute?.localNetwork)
                : found
            try check(epoch)
        } else {
            next = resources.canaryRoute?.withPortRoutes(halves)
        }
        guard next != resources.canaryRoute else { return resources }
        if let old = resources.canaryRoute, let next, !old.portRoutes, next == old.withPortRoutes(true) {
            let at = resources.routes.firstIndex(of: old.route).map { $0 + 1 } ?? resources.routes.endIndex
            resources.routes.insert(contentsOf: next.scopedHalves.filter { !resources.routes.contains($0) }, at: at)
            resources.canaryRoute = next
            try updateResource(resources, generation: epoch)
            try await ports.routes.install(next.scopedHalves, generation: epoch)
            try check(epoch)
            return resources
        }
        try await ports.routes.removeCanaryRoute(of: epoch)
        try check(epoch)
        if let old = resources.canaryRoute {
            resources.routes.removeAll(where: old.routes.contains)
        }
        // The IPv6 halves and the local route went with the canary; their own steps add them again where still needed.
        let rebuilt = next?.withIPv6Router(nil).withLocalNetwork(nil)
        resources.routes += rebuilt?.routes ?? []
        resources.canaryRoute = rebuilt
        try updateResource(resources, generation: epoch)
        try await ports.routes.install(rebuilt?.routes ?? [], generation: epoch)
        try check(epoch)
        return resources
    }

    /// The interface configure, off the actor (see `OffActor`); the caller re-checks its generation on return.
    private func configureOffActor(
        identity: TunnelIdentity, addresses: [IPAddressRange], mtu: UInt16, generation: Generation,
    ) async throws {
        try await offActor(.configure) {
            try await OffActor.configure(ports.device, identity: identity, addresses: addresses, mtu: mtu, generation: generation)
        }
    }

    private func networkDNS(_ profile: TunnelProfile) -> DNSConfiguration? {
        guard profile.installsTunnelDNS else { return nil }
        let domains: [String] = switch profile.protection.dnsPolicy {
        case let .split(values): values
        case .tunnelAll: [""]
        case .systemDefault: []
        }
        return DNSConfiguration(
            servers: profile.interface.dns.map(\.stringRepresentation),
            searchDomains: profile.interface.searchDomains,
            matchDomains: domains,
        )
    }
}
