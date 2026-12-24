// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// Why nothing may be claimed although WGEX's rules are loaded.
package enum PolicyDoubt: CaseIterable, Sendable {
    /// Another rule passes traffic ahead of WGEX's anchor (308).
    case earlierPass
    /// The main rule set no longer calls the anchors WGEX's rules hang from, or packet filtering is off.
    case notEvaluated

    package var message: String {
        switch self {
        case .earlierPass:
            "Another program has loaded a packet filter rule that lets traffic through before WGEX's rules. "
                + "WGEX cannot enforce protection until that rule is removed."
        case .notEvaluated:
            "This Mac's packet filter is off or no longer includes Apple's rules, so WGEX cannot enforce protection. "
                + "Restart your Mac. If you changed /etc/pf.conf, restore it first."
        }
    }
}

package extension TunnelController {
    var hasDoubt: Bool {
        PolicyDoubt.allCases.contains { $0.message == protectionFailureReason }
    }

    /// An open sign-in window claims no protection, so a doubt does not hide it: its countdown and its end must stay in reach.
    func isOpenWindow(_ protection: ProtectionState) -> Bool {
        if case .captiveWindow = protection { return hasDoubt }
        return false
    }

    /// What stands against a claim over rules that were just loaded. Another program's earlier rule never fails an apply. A
    /// packet filter that does not evaluate WGEX's rules at all fails only an apply that lets something through under a claim (a
    /// start, a sign-in window): a text that only tightens is loaded and held, so a stop goes on and ends.
    func policyDoubt(_ policy: PacketFilterPolicy) async -> PolicyDoubt? {
        guard policy != .disconnected else { return nil }
        if await ports.policy.earlierPassRule() { return .earlierPass }
        if !PolicyEnforcer.claims(policy), await ports.policy.evaluationLost() { return .notEvaluated }
        return nil
    }

    /// A doubt stands: protection is unknown and says why, and nothing else clears it but a clean run of the check.
    func recordDoubt(_ doubt: PolicyDoubt) {
        setPolicyFailure(DaemonFailure(code: doubt == .earlierPass ? .pfEarlierPass : .pfVerification), doubt: doubt)
        // An open sign-in window claims no protection, and its rules were measured: only what is ahead of them is in doubt.
        if Self.isCaptive(journal.snapshot().pfPolicy), let window = journal.snapshot().captiveWindow {
            snapshot.protection = .captiveWindow(expires: window.expiresAtWall)
            recordPolicyVerification()
        } else {
            snapshot.protection = .unknown
        }
        publish()
    }
}
