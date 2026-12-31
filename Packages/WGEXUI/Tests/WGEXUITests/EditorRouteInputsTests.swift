// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXUI

private struct EditorRouteInputsTests {
    /// Compares with what each row and each host name used to work out from a candidate profile of its own.
    private func expectMatch(_ model: ProfileEditorModel, sourceLocation: SourceLocation = #_sourceLocation) {
        let builds = model.routeInputBuilds
        let inputs = model.routeInputs
        for _ in 0 ..< 8 {
            #expect(model.routeInputs == inputs, sourceLocation: sourceLocation)
        }
        let profile = model.candidateProfile
        let blocked = profile.effectiveIPv6Policy == .blockOutside
        #expect(inputs.dnsServers == ProfileEditorModel.parts(model.draft.dns), sourceLocation: sourceLocation)
        #expect(inputs.ipv6Blocked == blocked, sourceLocation: sourceLocation)
        #expect(inputs.installsNoRoutes == profile.interface.installsNoRoutes, sourceLocation: sourceLocation)
        #expect(inputs.hasExclusions == !profile.exclusions.isEmpty, sourceLocation: sourceLocation)
        let carried = profile.interface.addresses + profile.peers.flatMap(\.allowedIPs)
        let outside = !profile.interface.dns.isEmpty && profile.interface.dns.allSatisfy { server in
            !carried.contains { $0.contains(server.address) } && !(server.address.isIPv6 && blocked)
        }
        let local = ProfileEditorModel.parts(model.draft.dns).allSatisfy(\.isEmpty) || outside
        for name in ["example.com", "example.net"] {
            #expect(model.exclusionResolvesOnLocalNetwork(name) == local, sourceLocation: sourceLocation)
        }
        #expect(!model.exclusionResolvesOnLocalNetwork("198.51.100.7"), sourceLocation: sourceLocation)
        #expect(!model.exclusionResolvesOnLocalNetwork("8080/tcp"), sourceLocation: sourceLocation)
        #expect(model.routeInputBuilds == builds + 1, "one build per draft revision", sourceLocation: sourceLocation)
    }

    @Test(arguments: [1, 40])
    func `shared route inputs follow every edit of the draft`(count: Int) throws {
        let parsed = try EditorFixtures.parsed()
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        while model.draft.peers.count < count {
            let number = model.draft.peers.count
            model.addPeer(intent: .existingServer)
            model.draft.peers[number].publicKey = try PublicKey(rawValue: Data(repeating: UInt8(number), count: 32)).base64
            model.draft.peers[number].allowedIPs = AllowedIPsModel(text: "10.\(number).0.0/16")
        }
        expectMatch(model)
        let last = model.draft.peers.count - 1
        let edits: [(ProfileEditorModel) -> Void] = [
            { $0.draft.dns = "" },
            { $0.draft.dns = "192.0.2.53" },
            { $0.draft.peers[last].allowedIPs = AllowedIPsModel(text: "192.0.2.0/24") },
            { $0.draft.peers[last].allowedIPs = AllowedIPsModel(text: "0.0.0.0/0") },
            { $0.draft.protection.ipv6Policy = .allowOutside },
            { $0.draft.protection.ipv6Policy = .tunnel },
            { $0.draft.dns = "2001:db8::53" },
            { $0.draft.dns = "not an address" },
            { $0.draft.peers[0].allowedIPs = AllowedIPsModel(text: "not a range") },
            { $0.draft.peers[0].publicKey = "not a key" },
            { $0.draft.installsNoRoutes = true },
            { $0.draft.exclusions = ["198.51.100.0/24"] },
            { $0.draft.exclusions = [] },
        ]
        for edit in edits {
            edit(model)
            expectMatch(model)
        }
    }
}
