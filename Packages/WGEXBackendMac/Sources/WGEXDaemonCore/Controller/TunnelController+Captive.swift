// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import WGEXCore
import WGEXDaemonProtocol
import WGEXEngineInterface
import WGEXPolicy

public extension TunnelController {
    /// Opens the sign-in window, or extends the open one (once). `extendOnly` is the `extendCaptiveWindow` request: it never
    /// opens a window, so asking for more time with none open (or after it closed meanwhile) lowers nothing.
    func openCaptiveWindow(seconds requested: Int, connectionUID: UInt32, extendOnly: Bool = false) async throws {
        guard (1 ... 3600).contains(requested), (1 ... 3600).contains(settings.captiveWindowSeconds)
        else { throw DaemonFailure.controllerInvalidConfiguration }
        // The daemon's own limit wins (N3): a longer-lived app cache (an older 300 s default) must not be refused after a
        // reinstalled daemon came up with the new 120 s default.
        let seconds = min(requested, settings.captiveWindowSeconds)
        // Lockdown allows nothing outside a tunnel, and a window is exactly that: it never opens or extends under it.
        guard !lockdownInForce else { throw DaemonFailure(code: .captiveLockdown) }
        try await requireSecureInstall()
        await drainLifecycle()
        guard !needsRecovery, let intended, intended.ownerUID == connectionUID || connectionUID == 0,
              (1 ... settings.captiveWindowSeconds).contains(seconds)
        else { throw DaemonFailure(code: .captiveUnavailable) }
        if let current = journal.snapshot().captiveWindow {
            _ = try CaptiveWindowModel.extend(
                current, seconds: seconds, maximum: settings.captiveWindowSeconds, continuous: clock.now, wall: clock.wallNow,
            )
        } else if extendOnly {
            throw DaemonFailure.captiveClosed
        }
        // On-demand waits out the sign-in (ADR-030 section 7): an action decided before the window opens is voided, and the
        // window's end evaluates again on the network as it is then.
        onDemandInputReceived()
        defer { onDemandInputApplied(.inputSettled) }
        try await maintenance { controller, epoch in try await controller.performOpenCaptive(
            seconds: seconds,
            generation: epoch,
            extendOnly: extendOnly,
        ) }
    }

    private func performOpenCaptive(seconds: Int, generation: Generation, extendOnly: Bool) async throws {
        // Repeated inside the serial slot: a Lockdown that committed while this waited must find nothing withdrawn or journalled.
        guard !lockdownInForce else { throw DaemonFailure(code: .captiveLockdown) }
        if let current = journal.snapshot().captiveWindow {
            let next = try CaptiveWindowModel.extend(
                current, seconds: seconds, maximum: settings.captiveWindowSeconds, continuous: clock.now, wall: clock.wallNow,
            )
            try journal.mutate(generation: generation) { $0.captiveWindow = next }
            try await applyCaptivePolicy(.captiveWindow(expires: next.expiresAtWall), generation: generation)
            transition(.captiveWindow(generation, expires: next.expiresAtWall), protection: .captiveWindow(expires: next.expiresAtWall))
            scheduleCaptiveClose(after: max(.zero, next.continuousDeadline - clock.now))
            return
        }
        guard !extendOnly else { throw DaemonFailure.captiveClosed }
        try await checkpoint(.openCaptive, generation: generation)
        try await applyCaptivePolicy(.error, generation: generation)
        do { try await ports.dns.remove(generation: generation) }
        catch { throw DaemonFailure(code: .captiveDNSFailed) }
        try check(generation)
        do { try await ports.routes.removeRoutes(of: generation) }
        catch { throw DaemonFailure(code: .captiveRoutesFailed) }
        try check(generation)
        let window = try CaptiveWindowModel.open(
            seconds: seconds, maximum: settings.captiveWindowSeconds, continuous: clock.now, wall: clock.wallNow,
        )
        let expires = window.expiresAtWall
        try journal.mutate(generation: generation) { $0.captiveWindow = window }
        try await applyCaptivePolicy(.captiveWindow(expires: expires), generation: generation)
        try entry(.openCaptive, .didApply, generation: generation)
        transition(.captiveWindow(generation, expires: expires), protection: .captiveWindow(expires: expires))
        rotation.retryTask?.cancel(); rotation.retryTask = nil
        maintenanceState.retryAt = nil
        scheduleCaptiveClose(after: .seconds(seconds))
    }

    private func applyCaptivePolicy(_ policy: PacketFilterPolicy, generation: Generation) async throws {
        do { try await applyPolicy(policy, generation: generation) }
        catch { throw DaemonFailure(code: .captivePolicyFailed) }
    }

    private func scheduleCaptiveClose(after duration: Duration) {
        captiveTask?.cancel()
        captiveTask = Task { [weak self, clock] in
            do { try await clock.sleep(for: duration); try Task.checkCancellation(); try await self?.closeCaptiveWindow(atDeadline: true) }
            catch { /* Cancellation is expected on replacement or manual close. The journal retains a failed close. */ }
        }
    }

    func closeCaptiveWindow() async throws {
        try await closeCaptiveWindow(atDeadline: false)
    }

    /// `atDeadline` is the window's own timer. The wait for the slot ignores cancellation and More Time may have committed
    /// during it, so the timer closes only a window whose time is up. The request closes at once.
    private func closeCaptiveWindow(atDeadline: Bool) async throws {
        await drainLifecycle()
        guard let window = journal.snapshot().captiveWindow else { return }
        if atDeadline {
            // Cancelled: another timer replaced this one, or the window's work ended.
            guard !Task.isCancelled else { return }
            guard CaptiveWindowModel.isExpired(window, continuous: clock.now) else {
                // An extension that recorded its deadline and then failed left no timer for it.
                scheduleCaptiveClose(after: window.continuousDeadline - clock.now)
                return
            }
        }
        onDemandInputReceived()
        defer { onDemandInputApplied(.inputSettled) }
        let epoch = generation
        let restart = engines[epoch] == nil ? intended : nil
        try await maintenance { controller, epoch in try await controller.performCloseCaptive(generation: epoch) }
        let timer = captiveTask; captiveTask = nil
        defer { timer?.cancel() }
        if let restart {
            _ = try await self.restart(restart, expectedGeneration: epoch)
        }
    }

    private func performCloseCaptive(generation: Generation) async throws {
        try withdrawCaptiveException()
        try await checkpoint(.closeCaptive, generation: generation)
        try await applyPolicy(.error, generation: generation)
        try await requireSecureInstall()
        guard let engine = engines[generation], let identity = resource(generation).identity else {
            guard intended != nil else { throw DaemonFailure(code: .captiveUnavailable) }
            try journal.mutate(generation: generation) { $0.captiveWindow = nil }
            try entry(.closeCaptive, .didApply, generation: generation)
            transition(.reasserting(generation, reason: .pathChanged), protection: .blocked)
            return
        }
        guard appliedPathSatisfied else { throw DaemonFailure.controllerOperationFailed }
        let networkChanged = try await rebuildUnderlayRoutes(identity: identity, generation: generation)
        // The sign-in network may hold one of the tunnel's ranges itself.
        try await settleLocalNetworkRoutes(generation: generation)
        try await ports.routes.install(resource(generation).routes, generation: generation)
        try check(generation)
        try await reconcileLocalRoute(generation: generation)
        let resources = resource(generation)
        if let dns = resources.dns {
            try await ports.dns.apply(dns, generation: generation)
        }
        try check(generation)
        try journal.mutate(generation: generation) { $0.captiveWindow = nil }
        if networkChanged {
            // The server is looked up again on this network; the refresh says whether the tunnel is active or reconnecting.
            try entry(.closeCaptive, .didApply, generation: generation)
            transition(.reasserting(generation, reason: .pathChanged), protection: .blocked)
            try await performRefreshEndpoints(generation: generation)
            return
        }
        try await applyPolicy(.connected(interfaceName: identity.name, endpoints: endpointAddresses), generation: generation)
        try await verifyOffActor(ProtectionExpectation(resources: resources, policy: journal.snapshot().pfPolicy, engine: engine))
        try await verifyPolicy()
        try check(generation); try entry(.closeCaptive, .didApply, generation: generation)
        transition(.active(generation), protection: .protected)
    }
}

/// A network that changes while a sign-in window is open.
package extension TunnelController {
    /// A window is open and its time is not up.
    var signInWindowOpen: Bool {
        journal.snapshot().captiveWindow.map { !CaptiveWindowModel.isExpired($0, continuous: clock.now) } ?? false
    }

    /// Loads the open window's rules again for the network as it is now: its interface, resolvers and local subnets. The
    /// deadline stays what it was, and routes and DNS stay withdrawn. Without a window, or once its time is up and its close
    /// is due, nothing changes.
    func renewCaptivePolicy(generation: Generation) async throws {
        guard signInWindowOpen, let window = journal.snapshot().captiveWindow else { return }
        try await applyCaptivePolicy(.captiveWindow(expires: window.expiresAtWall), generation: generation)
    }

    /// The routes the window withdrew were recorded for the router of that time. Records them for the router of now, before
    /// they go in again, and says whether the network changed while the window was open.
    private func rebuildUnderlayRoutes(identity: TunnelIdentity, generation: Generation) async throws -> Bool {
        guard let profile = policyProfile else { return rotation.refreshPending }
        let before = resource(generation).canaryRoute
        try await reconcileUnderlayRoutes(profile, identity: identity, underlayChanged: true, epoch: generation)
        try await reconcileIPv6Halves(profile, identity: identity, generation: generation)
        return rotation.refreshPending || resource(generation).canaryRoute != before
    }
}
