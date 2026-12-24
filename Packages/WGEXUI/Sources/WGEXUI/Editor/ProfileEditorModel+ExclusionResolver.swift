// SPDX-License-Identifier: MIT
import WGEXCore

package extension ProfileEditorModel {
    /// True for a host-name exclusion on a tunnel with no DNS server inside it (none set, or none that Allowed IPs carry): the
    /// Mac then resolves the name on the network the person is on, so that network decides which addresses it stands for. Any
    /// other tunnel resolves its names through its own servers, and an address, range or port needs no lookup.
    func exclusionResolvesOnLocalNetwork(_ entry: String) -> Bool {
        guard case .hostName? = try? TunnelExclusions.entry(entry) else { return false }
        if Self.parts(draft.dns).allSatisfy(\.isEmpty) { return true }
        let profile = candidateProfile, carried = profile.interface.addresses + profile.peers.flatMap(\.allowedIPs)
        guard !profile.interface.dns.isEmpty else { return false } // Not valid yet; the DNS row says so.
        return profile.interface.dns.allSatisfy { server in
            !carried.contains { $0.contains(server.address) } && !(server.address.isIPv6 && profile.effectiveIPv6Policy == .blockOutside)
        }
    }
}
