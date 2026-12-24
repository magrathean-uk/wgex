// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// Measuring what is loaded, and clearing the states a changed underlay leaves behind.
internal extension PolicyEnforcer {
    /// Names the crash-recovery anchor step in Lab builds; the first verified measurement ends the recovery (M1-20).
    func recoveryStep(_ step: DaemonDiagnostics.RecoveryStep) {
        guard recovering else { return }
        #if WGEX_LAB_BUILD
            DaemonDiagnostics.recovery(step)
        #endif
        if step == .verified {
            recovering = false
        }
    }

    /// The canary rule's count right before a canary is sent. pf counts every packet that reaches the rule, so an older count
    /// could be passed by ordinary traffic from before something stopped pf from evaluating the anchor. A count that rises
    /// above this one proves evaluation, and with it that pf is enabled.
    func freshCanaryBaseline() async throws -> UInt64 {
        try await runner.canaryEvaluations()
    }

    func measureCanary(after baseline: UInt64, checkingEnabled: Bool) async throws -> UInt64 {
        let readback = try await runner.command(["-a", PacketFilterRenderer.anchor, "-vsr"])
        guard PacketFilterReadback.canonical(readback.stdout) == loadedCanonical else { throw DaemonFailure.pfVerification }
        if checkingEnabled, try await !runner.isEnabled() {
            throw DaemonFailure.pfVerification
        }
        let count = try PacketFilterReadback.canaryEvaluations(readback.stdout)
        guard count > baseline else { throw DaemonFailure.pfVerification }
        evaluationLostSeen = false // the canary was evaluated: the main rule set calls the anchor and pf is on
        recoveryStep(.verified)
        switch loadedPolicy {
        case _ where earlierPassSeen && !earlierRechecking: verificationStatus = .unknown
        case .connected: verificationStatus = .protected
        case .captiveWindow: verificationStatus = .captiveWindow
        default: verificationStatus = .blocked
        }
        return count
    }

    func updateStateKills(phase: PFPhase, context: PFContext, modifiers: PFModifiers, enforcing: Bool) async throws {
        let interfaces = Set([context.underlay] + [modifiers.ipv6Underlay].compactMap(\.self))
        let blocking = enforcing && !modifiers.captiveWindow && phase != .disconnecting
        if blocking, blockingInterfaces.isEmpty || blockingInterfaces != interfaces || blockingUnderlayIdentity != underlayIdentity
            || (sourceKillPending && (!pendingFlushDone || sourceKillRunnable))
        {
            try await runner.killStates(.interface(context.underlay))
            try await killIPv6States(runner: runner, modifiers: modifiers, primary: context.underlay)
            for interface in signInInterfaces.subtracting(interfaces).sorted(by: { $0.name < $1.name }) {
                try await runner.killStates(.interface(interface))
            }
            signInInterfaces = []
            pendingFlushDone = true
        }
        if enforcing, modifiers.captiveWindow, modifiers.canary != .loopback {
            signInInterfaces.formUnion(interfaces)
        }
        if blocking {
            blockingInterfaces = interfaces; blockingUnderlayIdentity = underlayIdentity
        } else if !enforcing || modifiers.captiveWindow {
            blockingInterfaces = []; blockingUnderlayIdentity = nil
        }
        if enforcing {
            try await killPendingSourceStates()
        }
    }
}
