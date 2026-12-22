// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// The check for another program's rule ahead of WGEX's anchor. It decides what is claimed, never what is loaded.
internal extension PolicyEnforcer {
    /// Where protection is claimed, a policy that renders a tunnel pass or a window; every other policy only tightens.
    static func claims(_ policy: PacketFilterPolicy) -> Bool {
        switch policy {
        case .connecting, .connected, .captiveWindow: true
        default: false
        }
    }

    /// The main rule set's text if it calls `anchor "com.apple/*"`; nil if it no longer does (`evaluationLostSeen`).
    /// Whatever it finds is recorded, and nothing here refuses: the caller decides whether a missing anchor stops it.
    func readMainRules() async throws -> String? {
        let main = try await runner.command(["-s", "rules"])
        guard PacketFilterReadback.stockAnchorPresent(main.stdout) else {
            siblingAnchors = try await runner.command(["-a", "com.apple", "-s", "Anchors", "-v"]).stdout
            evaluationLostSeen = true
            #if WGEX_LAB_BUILD
                DaemonDiagnostics.verificationFailure(.anchorMissing)
                DaemonDiagnostics.log(DaemonFailure.pfVerification, context: "pf stock anchor")
            #endif
            return nil
        }
        evaluationLostSeen = false
        return main.stdout
    }

    /// The check for a policy that only tightens or lets go: the finding is recorded, never thrown.
    func noteStockAnchor() async throws {
        _ = try await readMainRules()
    }

    /// After a verification failure: does pf not evaluate WGEX's rules at all (anchor missing, or pf off)? A read that fails
    /// is no answer, so the failure stands.
    func evaluationLostNow() async -> Bool {
        let missing = try? await readMainRules() == nil
        let off = try? await !runner.isEnabled()
        if missing == true || off == true { evaluationLostSeen = true }
        return evaluationLostSeen
    }

    /// The main ruleset calls `anchor "com.apple/*"`; refuses (a claim) when it does not. With `inspectingEarlier`, also reads
    /// what pf evaluates before it and records whether anything there can pass traffic (`earlierPassSeen`).
    func verifyStockAnchor(inspectingEarlier: Bool = false) async throws {
        guard let main = try await readMainRules() else { throw DaemonFailure.pfVerification }
        guard inspectingEarlier else { return }
        let runner = runner
        let finding = try await PFEarlierRules.inspect(mainRules: main) {
            try await runner.system.run(arguments: $0, input: Data(), deadline: runner.deadline)
        }
        earlierPassSeen = finding.passes
        if finding.passes {
            verificationStatus = .unknown
            #if WGEX_LAB_BUILD
                DaemonDiagnostics.log(DaemonFailure(code: .pfEarlierPass), context: "pf rule before stock anchor")
            #endif
        }
    }

    /// After the rules are loaded and their states cleared: may protection be claimed? A pass or quick rule ahead of the
    /// anchor (and a `nat pass`) means no, with the reason 308; the rules stay loaded. A blocking load, which tightens, never
    /// fails on this check: only what it reads decides what is claimed.
    func checkEarlierRules(after policy: PacketFilterPolicy) async throws {
        switch policy {
        case .disconnected, .disconnecting, .connecting: return // no protection is claimed by the empty anchor or a transient
        default: break
        }
        do { try await verifyStockAnchor(inspectingEarlier: true) }
        catch {
            switch policy {
            case .connected, .captiveWindow: throw error
            default: return
            }
        }
    }

    // The translation needs the main ruleset's nat-anchor; checked on every connected apply that would translate.
}
