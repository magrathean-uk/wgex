// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// App-supplied daemon operations kept separate from install repair and local status replay.
    @MainActor
    public struct MacDaemonHooks {
        /// This copy of WGEX runs from somewhere other than /Applications/WGEX.app, read once at launch. macOS would register a
        /// service that refuses every tunnel, so setup says to move the app instead of registering it.
        public var outsideApplications = false
        /// Explicit update authorisation and registration; never called on reconnect.
        public var finishUpdate: (() async throws -> Void)?
        /// Shared kernel clock supplied by the daemon adapter; previews use process uptime.
        public var continuousNow: () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }
        /// Requests measured status from the service, reconnecting if necessary.
        public var refreshStatus: (() async throws -> Void)?
        /// Stops the service's current intent, even while a start is pending.
        public var stopCurrent: (() async throws -> Void)?
        /// A switch to another tunnel: stops the current intent and hands it to the named tunnel, so the service keeps its
        /// blocking rules throughout (a service that does not know the field stops as `stopCurrent` does). Nil falls back to
        /// `stopCurrent`.
        public var stopCurrentForSwitch: ((UUID) async throws -> Void)?
        /// `stopCurrentForSwitch`, unless a cutover trial is armed (refusal as for `stopCurrentUnlessTrial`).
        public var stopCurrentForSwitchUnlessTrial: ((UUID) async throws -> Void)?
        /// Reads the service's current status without publishing it. Register Again reads it when the service cannot grant
        /// its unregister lease (an older service, say), so a trial armed since the last report is asked about (M04-T34).
        public var currentStatus: (() async throws -> TunnelStatus)?
        /// M04-T37: stops the current intent unless a cutover trial is armed; while one is, the service refuses it and this
        /// throws ``MacTrialArmedRefusal``. Nil without the service's guard (previews, tests): the last report decides.
        public var stopCurrentUnlessTrial: (() async throws -> Void)?
        /// M04-T37: disarms on-demand unless a cutover trial is armed for the profile (refusal as above).
        public var disarmOnDemandUnlessTrial: ((UUID) async throws -> Void)?
        /// M04-T37: the unregister lease Register Again asks for first: refused while a trial is armed (as above), and once
        /// granted the service refuses a cutover start until it exits or the lease lapses.
        public var quiesceForUnregister: (() async throws -> Void)?
        /// M04-T37 fix round 1: just before the unregister, whether the lease granted above is still held (unexpired, by the
        /// same service process, renewed there now); false asks for it again.
        public var unregisterLeaseHeld: (() async -> Bool)?
        /// M04-T37: ends the armed cutover trial explicitly (`abortCutover`) after the user chose End Trial. Fix round 1: it
        /// names the trial the prompt showed; the service refuses with ``MacTrialChangedRefusal`` when that trial was
        /// confirmed, replaced or is gone. The guarded requests above are used only with it.
        public var endTrial: ((UUID) async throws -> Void)?
        /// Read-only secure-install measurement; never prompts for authorisation.
        public var secureInstallStatus: (() async throws -> SecureInstallState)?
        /// Register Again's bounded unregister, wait for the removal and register tries, shared with the update hand-over. Nil
        /// without the app's service adapter (previews, tests): one plain unregister and register.
        public var reregister: (() async throws -> Void)?
        /// Refreshes service approval on application activation.
        public var refreshServiceApproval: (() -> Void)?
        /// Propagates the existing surface visibility signal to automatic reconnection.
        public var visibility: ((Bool) -> Void)?
        /// Called each time a connected service reports a verified install (launch, registration, reconnection or repair):
        /// the app installs the saved tunnels the service does not have (M04-T34).
        public var daemonReady: (() async -> Void)?

        /// Another copy of WGEX changed this tunnel, so the service refuses this copy's version of it. Reads the service's revision
        /// and the saved tunnel again, for the person to review; nil without such a conflict, or when either cannot be read.
        public var reloadConflicted: ((UUID) async -> TunnelProfile?)?

        /// An empty set supports previews without constructing system services.
        public init() {}
    }

    /// Update copy is independent of protection evidence.
    public enum MacUpdateHandoffState: Sendable, Equatable {
        /// No registration replacement is pending.
        case idle
        /// The service is replacing an older build.
        case finishing
        /// The replacement needs approval through the existing System Settings deep link.
        case needsApproval
    }

    /// Registration of the background service, from setup and the Background Service page.
    public extension MacShellModel {
        func registerService() async {
            guard !hostGuarded else { operationMessage = MacShellCopy.hostGuard; return }
            await perform {
                // The controller reconciles SMAppService throws with pending approval;
                // a successful registration leaves the error toast clear.
                try await self.service.register()
                self.uninstall.serviceRegistered()
                await self.refreshService()
            }
        }

        func reregisterService() async {
            guard !hostGuarded else { operationMessage = MacShellCopy.hostGuard; return }
            // Unregistering stops the running service, and its replacement rolls an armed cutover trial back at startup
            // (M04-T34 review), so a trial is asked about first; the dialog's default keeps it. M04-T37: the service's
            // unregister lease closes the window between that check and the unregister; fix round 1: it is confirmed still
            // held just before the unregister, and asked for again when it lapsed or the service restarted.
            guard await admitsServiceRestart(), await admitsUnregisterNow() else { return }
            await perform {
                if let reregister = self.daemonHooks.reregister {
                    try await reregister()
                } else {
                    try await self.service.unregister()
                    self.receiveService(.notRegistered)
                    try await self.service.register()
                }
                self.uninstall.serviceRegistered()
                await self.refreshService()
            }
        }

        /// The restart takes an active tunnel down for a moment, so it is asked about by name. An armed trial has its own
        /// question, which follows.
        private func admitsServiceRestart() async -> Bool {
            guard let confirm = confirmServiceRestart, let active = activeProfileID else { return true }
            if case .armed = status.cutover {
                return true
            }
            return await confirm(profiles.first { $0.id == active }?.name ?? MacStrings.activeTunnel)
        }
    }

    public extension MacShellModel {
        /// The install state the service page shows: a misplaced app is known before any service has answered.
        var shownInstall: SecureInstallState {
            daemonHooks.outsideApplications ? .needsAttention(.notInApplications) : secureInstall
        }

        /// Announces availability without starting an update or displaying an admin prompt.
        func offerUpdate(_ available: Bool) {
            updateAvailable = available
            if !available { updatePageShown = false }
        }

        /// Only the service-card/onboarding button invokes this administrative action.
        func finishUpdate() async {
            guard !hostGuarded, !busy, let finish = daemonHooks.finishUpdate else { return }
            await perform {
                do {
                    try await finish()
                    self.updateAvailable = false
                    self.uninstall.serviceRegistered()
                    // Waiting for approval is not the end: its message stays until the new service connects.
                    if self.updateHandoff != .needsApproval {
                        self.receiveUpdateHandoff(.idle)
                    }
                } catch {
                    self.receiveUpdateHandoff(.idle)
                    throw error
                }
            }
        }

        /// Shows registration progress without making a new protection claim.
        func receiveUpdateHandoff(_ state: MacUpdateHandoffState) {
            updateHandoff = state
            switch state {
            case .idle: operationMessage = nil
            case .finishing: operationMessage = MacStrings.finishingUpdate
            case .needsApproval:
                operationMessage = MacStrings.needsApprovalAgain
                receiveService(.requiresApproval)
            }
        }

        /// The new service connected after the approval; a message shown since then stays.
        package func endUpdateApproval() {
            guard updateHandoff == .needsApproval else { return }
            updateHandoff = .idle
            if operationMessage == MacStrings.needsApprovalAgain {
                operationMessage = nil
            }
        }

        /// Reads install evidence without taking the mutation/busy slot.
        func refreshSecureInstall() async {
            guard let read = daemonHooks.secureInstallStatus, daemonRunning, !hostGuarded else { return }
            let revision = connectionRevision
            do {
                let measured = try await read()
                guard revision == connectionRevision, !Task.isCancelled else { return }
                secureInstall = measured
                if measured == .verified {
                    uninstall.serviceVerified()
                    await daemonHooks.daemonReady?()
                }
            } catch {
                guard revision == connectionRevision, !Task.isCancelled else { return }
                secureInstall = .notReporting
            }
        }
    }
#endif
