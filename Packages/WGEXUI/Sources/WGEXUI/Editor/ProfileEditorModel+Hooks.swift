// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

public extension ProfileEditorModel {
    /// "Convert": applies the convertible hook lines to the DNS, search domain and AllowedIPs fields and drops those lines
    /// from the draft. Other lines are kept and stay off. The change is an ordinary edit: Save stores it, Cancel drops it.
    func convertHooks() {
        var dns = Self.parts(draft.dns), domains = Self.parts(draft.searchDomains)
        var routes: [String] = []
        for hook in draft.hooks where hook.retained && hook.classification.category == .convertible {
            for proposal in hook.classification.proposals {
                switch proposal {
                case let .dnsServers(servers): dns += servers.filter { !dns.contains($0) }
                case let .searchDomains(values): domains += values.filter { !domains.contains($0) }
                case let .route(cidr): routes.append(cidr)
                }
            }
        }
        draft.hooks.removeAll { $0.retained && $0.classification.category == .convertible }
        draft.dns = dns.joined(separator: ", "); draft.searchDomains = domains.joined(separator: ", ")
        for index in draft.peers.indices {
            let existing = draft.peers[index].allowedIPs.texts
            draft.peers[index].allowedIPs = AllowedIPsModel(existing + routes.filter { !existing.contains($0) })
        }
        hookChoice = .off
    }
}
