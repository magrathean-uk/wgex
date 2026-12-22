// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// App-supplied daemon operations kept separate from install repair and local status replay.
    @MainActor
    public struct MacDaemonHooks {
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
        /// Refreshes service approval on application activation.
        public var refreshServiceApproval: (() -> Void)?
        /// Propagates the existing surface visibility signal to automatic reconnection.
        public var visibility: ((Bool) -> Void)?
        /// Called each time a connected service reports a verified install (launch, registration, reconnection or repair):
        /// the app installs the saved tunnels the service does not have (M04-T34).
        public var daemonReady: (() async -> Void)?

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

    public extension MacShellModel {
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
                    self.receiveUpdateHandoff(.idle)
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

        /// Reads install evidence without taking the mutation/busy slot.
        func refreshSecureInstall() async {
            guard let read = daemonHooks.secureInstallStatus, daemonRunning, !hostGuarded else { return }
            let revision = connectionRevision
            do {
                let measured = try await read()
                guard revision == connectionRevision, !Task.isCancelled else { return }
                secureInstall = measured
                if measured == .verified {
                    await daemonHooks.daemonReady?()
                }
            } catch {
                guard revision == connectionRevision, !Task.isCancelled else { return }
                secureInstall = .notReporting
            }
        }
    }
#endif
