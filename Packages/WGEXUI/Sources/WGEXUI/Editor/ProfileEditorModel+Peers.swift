// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// Peer edits that touch only the draft: moved out of the model body unchanged.
public extension ProfileEditorModel {
    /// Choose the existing-server path without retaining a generated value.
    func useExistingServer(peerID: UUID) {
        guard let index = draft.peers.firstIndex(where: { $0.id == peerID }) else { return }
        draft.peers[index].linkIntent = .existingServer
        removePresharedKey(peerID: peerID)
    }

    func movePeers(from offsets: IndexSet, to destination: Int) {
        guard destination >= 0, destination <= draft.peers.count, offsets.allSatisfy({ draft.peers.indices.contains($0) }) else { return }
        let moving = offsets.sorted().map { draft.peers[$0] }
        let insertion = destination - offsets.filter { $0 < destination }.count
        for index in offsets.sorted().reversed() {
            draft.peers.remove(at: index)
        }
        draft.peers.insert(contentsOf: moving, at: insertion)
    }

    func allTraffic(peerID: UUID) {
        guard let index = draft.peers.firstIndex(where: { $0.id == peerID }) else { return }
        draft.peers[index].allowedIPs.setAllTraffic()
    }

    /// Turns a peer's "Exclude private networks" control on or off with the draft's DNS servers (DEC-020).
    func setPrivateNetworksExcluded(_ isOn: Bool, peerID: UUID) {
        guard let index = draft.peers.firstIndex(where: { $0.id == peerID }) else { return }
        draft.peers[index].allowedIPs.setPrivateNetworksExcluded(isOn, dnsServers: Self.parts(draft.dns))
    }
}
