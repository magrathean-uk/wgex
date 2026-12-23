// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXEngineInterface

/// While a tunnel reconnects its packet filter lets no app traffic into the engine, so only the daemon can start a handshake.
@Suite(.timeLimit(.minutes(1)))
private struct ReconnectHandshakeTests {
    private func handshakes(_ harness: ControllerHarness) -> Int {
        harness.trace.calls.filter { $0 == "engine.handshake" }.count
    }

    @Test
    func `every retry against a dead peer asks for a handshake and the peer's return reconnects`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        await harness.ports.setAnswers(["192.0.2.1"])
        let epoch = try await harness.start()
        for (attempt, delay) in [5, 10, 20, 40].enumerated() {
            harness.clock.advance(.seconds(10)); try await harness.controller.tick()
            #expect(await harness.controller.status.phase == .reasserting(epoch, reason: .endpointRotation))
            try await waitForCondition { harness.clock.pendingSleeps.contains(.seconds(delay)) }
            #expect(handshakes(harness) == attempt)
            harness.clock.advance(.seconds(delay))
            try await waitForCondition {
                let asked = harness.trace.calls.filter { $0 == "engine.handshake" }.count
                let idle = await harness.controller.operation == nil
                return asked > attempt && idle
            }
            #expect(handshakes(harness) == attempt + 1)
        }
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: epoch)
        #expect(await harness.controller.status.phase == .active(epoch))
        #expect(await harness.controller.status.protection == .protected)
        _ = try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
    }

    @Test
    func `a rotation asks for a handshake once the engine has the next endpoint`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); _ = try await harness.start()
        #expect(handshakes(harness) == 0)
        harness.clock.advance(.seconds(10)); try await harness.controller.tick()
        let calls = harness.trace.calls
        let moved = try #require(calls.firstIndex(of: "engine.endpoints"))
        let asked = try #require(calls.firstIndex(of: "engine.handshake"))
        #expect(moved < asked)
        #expect(handshakes(harness) == 1)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `a server that answers every retry does not keep the back-off short while another one stays dead`() async throws {
        let harness = try ControllerHarness()
        var profile = harness.profile
        var dead = profile.peers[0]
        dead.publicKey = try ControllerHarness.publicKey(keyFile: "server.key")
        dead.endpoint = try Endpoint(validatingHost: "192.0.2.2", port: 51820)
        dead.allowedIPs = try [IPAddressRange("198.51.100.0/24")]
        profile.peers.append(dead)
        try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        await harness.ports.setAnswers(["192.0.2.1"])
        let epoch = try await harness.start()
        for (attempt, delay) in [5, 10, 20, 40].enumerated() {
            harness.clock.advance(.seconds(10)); try await harness.controller.tick()
            try await waitForCondition { harness.clock.pendingSleeps.contains(.seconds(delay)) }
            harness.clock.advance(.seconds(delay))
            try await waitForCondition {
                let asked = harness.trace.calls.filter { $0 == "engine.handshake" }.count
                let idle = await harness.controller.operation == nil
                return asked == attempt + 1 && idle
            }
            let alive = profile.peers[0].publicKey
            await harness.controller.consume(.handshakeCompleted(peer: alive, at: harness.clock.wallNow), generation: epoch)
            #expect(await harness.controller.status.phase == .reasserting(epoch, reason: .endpointRotation))
        }
        await harness.controller.consume(.handshakeCompleted(peer: dead.publicKey, at: harness.clock.wallNow), generation: epoch)
        #expect(await harness.controller.status.phase == .active(epoch))
        _ = try await harness.controller.stop(profileID: profile.id, connectionUID: ControllerHarness.uid)
    }
}
