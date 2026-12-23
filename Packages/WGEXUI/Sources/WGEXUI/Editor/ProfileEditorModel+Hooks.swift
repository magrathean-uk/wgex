// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

public extension ProfileEditorModel {
    /// Turn hooks off or Run anyway was chosen. The service is told only by a save, so this is a change that Cancel would lose.
    var hookRequestPending: Bool {
        hooksRevokeRequested || hookChoice != .off
    }

    /// "Convert": applies the convertible hook lines to the DNS, search domain and AllowedIPs fields and drops those lines
    /// from the draft, as the import review does. Other lines are kept and stay off; `hookConversionNotes` says why a
    /// route stayed. The change is an ordinary edit: Save stores it, Cancel drops it.
    func convertHooks() {
        var dns = Self.parts(draft.dns), domains = Self.parts(draft.searchDomains)
        let plan = HookConversionPlan(
            hooks: draft.hooks,
            allowedIPs: draft.peers.map { peer in
                peer.allowedIPs.texts.compactMap { try? IPAddressRange($0.trimmingCharacters(in: .whitespaces)) }
            },
            installsNoRoutes: draft.installsNoRoutes,
        )
        for server in plan.dnsServers where !dns.contains(server) { dns.append(server) }
        for domain in plan.searchDomains where !domains.contains(domain) { domains.append(domain) }
        draft.hooks = plan.remaining
        hookConversionNotes = plan.notes
        draft.dns = dns.joined(separator: ", "); draft.searchDomains = domains.joined(separator: ", ")
        for route in plan.routes {
            // The DNS change above may have added the same host route.
            guard !draft.peers[route.server].allowedIPs.blocks.contains(route.range) else { continue }
            draft.peers[route.server].allowedIPs.add(route.range.stringRepresentation)
        }
        hookChoice = .off
    }
}
