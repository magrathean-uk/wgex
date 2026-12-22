// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// The check for another program's rule ahead of WGEX's anchor. It decides what is claimed, never what is loaded.
internal extension PolicyEnforcer {
    /// The main ruleset calls `anchor "com.apple/*"`. With `inspectingEarlier`, also reads what pf evaluates before it and
    /// records whether anything there can pass traffic (`earlierPassSeen`): only where protection is claimed.
    func verifyStockAnchor(inspectingEarlier: Bool = false) async throws {
        let main = try await runner.command(["-s", "rules"])
        guard PacketFilterReadback.stockAnchorPresent(main.stdout) else {
            siblingAnchors = try await runner.command(["-a", "com.apple", "-s", "Anchors", "-v"]).stdout
            #if WGEX_LAB_BUILD
                DaemonDiagnostics.verificationFailure(.anchorMissing)
                DaemonDiagnostics.log(DaemonFailure.pfVerification, context: "pf stock anchor")
            #endif
            throw DaemonFailure.pfVerification
        }
        guard inspectingEarlier else { return }
        let runner = runner
        let finding = try await PFEarlierRules.inspect(mainRules: main.stdout) {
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
