// SPDX-License-Identifier: MIT
#if os(macOS)
    import os
    import WGEXCore
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    import WGEXUI

    /// Keeps safe display copy from the original wire error alongside its flattened machine category.
    public struct MacDaemonOperationFailure: Error {
        public let original: DaemonError
        public let copy: MacErrorCopy
        public let mapped: TunnelError

        public init(original: DaemonError) {
            self.original = original
            copy = MacAppErrorCopy.resolve(original)
            mapped = original.tunnelError
        }
    }

    /// Feeds the daemon client's connection states into the Mac shell.
    public enum MacDaemonBridge {
        /// Maps machine-facing categories, optionally retaining the original daemon category's safe copy.
        public static func mapDaemonError<Value>(
            preservingCopy: Bool = false, _ action: () async throws -> Value,
        ) async throws -> Value {
            do { return try await action() }
            catch let DaemonError.cutoverArmed(deadline, trial) {
                throw MacTrialArmedRefusal(deadline: deadline, trial: trial)
            } catch DaemonError.cutoverTrialChanged {
                throw MacTrialChangedRefusal()
            } catch {
                #if WGEX_LAB_BUILD
                    // The copy adapter selects fixed catalogue text; no reflected type or payload reaches logs.
                    let label = MacAppErrorCopy.resolve(error).title
                    Logger(subsystem: "com.magrathean.WGEXApp.lab", category: "app")
                        .log(
                            "Daemon call failed: \(label, privacy: .public)",
                        )
                #endif
                if preservingCopy, let daemon = error as? DaemonError {
                    throw MacDaemonOperationFailure(original: daemon)
                }
                throw (error as? DaemonError)?.tunnelError ?? error
            }
        }

        /// M04-T37: the service's refusal of a request sent "unless a cutover trial is armed" becomes the shell's typed
        /// refusal, so the shell asks, and its refusal of an End Trial whose trial changed becomes the shell's, so the shell
        /// refreshes; every other error passes unchanged.
        public static func trialGuarded<Value>(_ action: () async throws -> Value) async throws -> Value {
            do { return try await action() }
            catch let DaemonError.cutoverArmed(deadline, trial) { throw MacTrialArmedRefusal(deadline: deadline, trial: trial) }
            catch DaemonError.cutoverTrialChanged { throw MacTrialChangedRefusal() }
        }

        /// Installs read-only measurement and cancellation paths without opening XPC.
        @MainActor public static func configure(_ daemon: MacDaemonComposition?, shell: MacShellModel) {
            guard let daemon, !shell.hostGuarded else { return }
            if let service = shell.service as? ServiceController {
                shell.daemonHooks.refreshServiceApproval = { service.refresh() }
                shell.daemonHooks.reregister = { try await DaemonUpdateHandoff.reregister(service) }
            }
            shell.daemonHooks.finishUpdate = { [weak shell] in
                guard let shell else { return }
                do {
                    try await daemon.finishUpdate(service: shell.service) { state in
                        // Nothing answers until the user has allowed the new service.
                        await shell.receiveConnection(state == .needsApproval ? .disconnected(lastError: nil) : .connecting)
                        await shell.receiveUpdateHandoff(state == .needsApproval ? .needsApproval : .finishing)
                    }
                } catch {
                    shell.receiveUpdateHandoff(.idle)
                    await daemon.client.republishConnectionState()
                    await apply(daemon.client.currentConnectionState(), shell: shell)
                    throw error
                }
            }
            shell.daemonHooks.continuousNow = { XPCClock.continuousSeconds }
            shell.daemonHooks.refreshStatus = { try await daemon.client.refreshStatus() }
            shell.daemonHooks.stopCurrent = { try await daemon.client.stopCurrent() }
            // M04-T37: the service refuses these while a cutover trial is armed, and the shell then asks (Keep Trial default).
            shell.daemonHooks.stopCurrentUnlessTrial = {
                try await trialGuarded { try await daemon.client.stopCurrentUnlessCutoverArmed() }
            }
            shell.daemonHooks.stopCurrentForSwitch = { target in try await daemon.client.stopCurrent(switchingTo: target) }
            shell.daemonHooks.stopCurrentForSwitchUnlessTrial = { target in
                try await trialGuarded { try await daemon.client.stopCurrentUnlessCutoverArmed(switchingTo: target) }
            }
            shell.daemonHooks.disarmOnDemandUnlessTrial = { id in
                try await mapDaemonError(preservingCopy: true) { try await daemon.client.disarmOnDemandUnlessCutoverArmed(id) }
            }
            shell.daemonHooks.quiesceForUnregister = { try await trialGuarded { try await daemon.client.quiesceForUnregister() } }
            shell.daemonHooks.unregisterLeaseHeld = { await daemon.client.holdsUnregisterLease() }
            shell.daemonHooks.endTrial = { trial in try await trialGuarded { try await daemon.client.endCutoverTrial(trial) } }
            shell.daemonHooks.secureInstallStatus = { try await daemon.secureInstallStatus() }
            shell.daemonHooks.visibility = { visible in Task { await daemon.client.setSurfaceVisible(visible) } }
        }

        @MainActor private static func apply(_ state: DaemonConnectionState, shell: MacShellModel) {
            switch state {
            case let .connected(build): shell.receiveConnection(.connected(daemonBuild: build))
            case let .secureInstallRequired(build):
                shell.receiveConnection(.connected(daemonBuild: build))
                shell.reportSecureInstallRequired()
            case .connecting: shell.receiveConnection(.connecting)
            case let .disconnected(error): shell.receiveConnection(.disconnected(lastError: error?.rawValue))
            }
        }

        /// Observes until cancelled; does nothing without a client or while the host guard refuses. The update is offered for an
        /// older service that answers, and for one that this app cannot talk to beyond the hand-over (another protocol version).
        public static func observeConnection(_ client: DaemonClient?, shell: MacShellModel) async {
            guard let client, !shell.hostGuarded else { return }
            for await state in await client.connectionStates() {
                guard !Task.isCancelled else { return }
                switch state {
                case let .connected(build):
                    shell.receiveConnection(.connected(daemonBuild: build))
                    await shell.offerUpdate(build < client.clientBuild)
                case let .secureInstallRequired(build):
                    shell.receiveConnection(.connected(daemonBuild: build))
                    shell.reportSecureInstallRequired()
                case .connecting: shell.receiveConnection(.connecting)
                case let .disconnected(error):
                    shell.receiveConnection(.disconnected(lastError: error?.rawValue))
                    if error == .serviceOutdated {
                        shell.offerUpdate(true)
                    }
                }
            }
        }
    }
#endif
