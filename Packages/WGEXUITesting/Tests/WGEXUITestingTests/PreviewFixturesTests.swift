// SPDX-License-Identifier: MIT

import Testing
import WGEXCore
import WGEXTesting
import WGEXUI
import WGEXUITesting

private struct PreviewFixturesTests {
    @Test
    func `the preview measurement is the server's, so its address shows as in use`() throws {
        var bytes = try Array(FixtureLoader.repository().data("conf/ipv6-dual-stack.conf"))
        let profile = try parseWgQuick(&bytes, name: "Home").profile
        let now = PreviewFixtures.referenceDate
        var status = TunnelStatus(
            phase: .active(Generation(rawValue: 3)), protection: .protected, transport: nil, health: .idle, recentEvents: [],
        )
        status.activeProfileID = profile.id
        func address(_ peers: [PeerStatistics]) -> String? {
            let page = IOSTunnelPagePresentation(
                profile: profile, status: status, activeProfileID: profile.id, userInitiated: true,
                statistics: TunnelStatistics(generation: 3, sampledAt: now, interfaceName: "utun4", listenPort: nil, peers: peers),
                protection: ProtectionPolicy(ipv6Policy: .tunnel), device: .iPhone, now: now,
            )
            return page.groups.flatMap(\.rows).first { $0.id == "peer.0.address" }?.value
        }
        let measured = PreviewFixtures.serverSample(of: profile, lastHandshake: now, rxBytes: 1, txBytes: 1)
        #expect(address(measured) == "[2001:db8::1]:51820")
        let unmatched = PeerStatistics(
            publicKey: profile.interface.publicKey, endpoint: profile.peers.first?.endpoint, lastHandshake: now, rxBytes: 1,
            txBytes: 1, persistentKeepalive: 25,
        )
        #expect(address([unmatched]) == PhaseStrings.notObservedYet)
    }

    @Test
    func `every phase has a preview status`() {
        #expect(PreviewFixtures.statuses.count == 8)
        #expect(Set(PreviewFixtures.statuses.map(\.id)).count == PreviewFixtures.statuses.count)
    }

    @Test
    func `fake backends start from the requested status`() async throws {
        let active = try #require(PreviewFixtures.statuses.first { $0.id == "Active" })
        let backend = await PreviewFixtures.backend(showing: active.status)
        #expect(backend.currentStatus.phase == active.status.phase)
        #expect(backend.installedProfiles.map(\.id) == [PreviewFixtures.profile.id])
        let controller = PreviewFixtures.serviceController()
        var states = controller.state.makeAsyncIterator()
        #expect(await states.next() == .requiresApproval)
    }
}
