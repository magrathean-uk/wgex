// SPDX-License-Identifier: MIT
import Foundation

public extension TunnelProfile {
    /// What "Convert" does: every hook line the classifier found convertible is replaced by the native setting it stood for
    /// (DNS servers, search domains, routes added to each peer's `AllowedIPs`) and removed from the hooks. Clean-up lines
    /// (`resolvconf -d`, `ip route del`) are simply removed. Lines that are not convertible stay, and stay off.
    /// Nothing is executed. `converted` counts the removed lines.
    func convertingHooks() -> (profile: TunnelProfile, converted: Int) {
        var result = self
        var converted = 0
        result.hooks = hooks.filter { hook in
            guard hook.retained, hook.classification.category == .convertible else { return true }
            converted += 1
            for proposal in hook.classification.proposals {
                result.apply(proposal)
            }
            return false
        }
        return (result, converted)
    }

    private mutating func apply(_ proposal: NativeSettingProposal) {
        switch proposal {
        case let .dnsServers(servers):
            for server in servers.compactMap({ try? DNSServer($0) }) where !interface.dns.contains(server) {
                interface.dns.append(server)
            }
        case let .searchDomains(domains):
            for domain in domains where !interface.searchDomains.contains(domain) {
                interface.searchDomains.append(domain)
            }
        case let .route(cidr):
            guard let range = try? IPAddressRange(cidr) else { return }
            for index in peers.indices where !peers[index].allowedIPs.contains(range) {
                peers[index].allowedIPs.append(range)
            }
        }
    }
}
