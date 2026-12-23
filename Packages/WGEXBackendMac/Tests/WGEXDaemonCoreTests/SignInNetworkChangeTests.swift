// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol
import WGEXEngineInterface

/// A sign-in window while the network changes, or cannot be read: whoever opens one often joins the hotel Wi-Fi afterwards.
@Suite(.timeLimit(.minutes(1)))
private struct SignInNetworkChangeTests {
    private static let offline = UnderlaySnapshot(v4: nil, v6: nil, resolvers: [], interfaceNames: [])

    /// Another network on the same interface: only its resolvers and local subnet differ.
    private static func hotel() throws -> UnderlaySnapshot {
        try UnderlaySnapshot(
            v4: 4, v6: 6, resolvers: ["198.51.100.53"], interfaceNames: ["underlay-test"],
            lanSubnets: [IPAddressRange("198.51.100.0/24")],
        )
    }

    /// A tunnel with its sign-in window open: one that was up, or one whose start failed and that has no engine.
    private func signIn(engine: Bool) async throws -> (ControllerHarness, CaptiveWindowRecord) {
        let harness = try ControllerHarness(); try await harness.install()
        if engine {
            _ = try await harness.start()
        } else {
            harness.trace.fail(at: "verify")
            await #expect(throws: (any Error).self) { _ = try await harness.start() }
        }
        #expect(await harness.controller.engines.isEmpty != engine)
        try await harness.controller.openCaptiveWindow(seconds: 60, connectionUID: ControllerHarness.uid)
        return try (harness, #require(harness.journal.snapshot().captiveWindow))
    }

    @Test(arguments: [true, false], [true, false])
    func `joining another network keeps the window and gives its rules that network's resolvers`(engine: Bool, lost: Bool) async throws {
        let (harness, window) = try await signIn(engine: engine)
        let offset = harness.trace.calls.count
        var events = try [UnderlayEvent(snapshot: Self.hotel(), satisfied: true)]
        if lost {
            events.insert(UnderlayEvent(snapshot: Self.offline, satisfied: false), at: 0)
        }
        for event in events {
            harness.clock.advance(.seconds(5))
            try await harness.controller.networkChanged(trigger: .configuration, underlay: event)
            #expect(harness.journal.snapshot().captiveWindow == window, "the deadline stays what it was")
            #expect(await harness.ports.policy == .captiveWindow(expires: window.expiresAtWall))
            #expect(await harness.ports.modifiers.last?.underlay == event.snapshot)
            #expect(await harness.ports.modifiers.last?.captiveWindow == window)
            #expect(await harness.controller.status.protection == .captiveWindow(expires: window.expiresAtWall))
        }
        let calls = harness.trace.calls.dropFirst(offset)
        #expect(!calls.contains { ["routes.install", "dns.apply", "pf.error", "resolver.resolve"].contains($0) }, "\(calls)")
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `a network lost after the window's time is up still ends in the failure rules`() async throws {
        let (harness, _) = try await signIn(engine: true)
        harness.clock.advance(.seconds(61))
        await #expect(throws: (any Error).self) {
            try await harness.controller.pathChanged(Self.offline, satisfied: false)
        }
        #expect(harness.journal.snapshot().captiveWindow == nil)
        #expect(await harness.controller.status.protection == .blocked)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `closing the window sends the tunnel's packets through the router of the network joined meanwhile`() async throws {
        let stack = try await ModelStack()
        let generation = try await stack.start()
        await stack.host.handshake(generation, on: stack.controller)
        try await stack.controller.openCaptiveWindow(seconds: 60, connectionUID: ControllerHarness.uid)
        #expect(stack.model.owned.isEmpty)
        try await stack.controller.networkChanged(trigger: .configuration, underlay: UnderlayEvent(
            snapshot: UnderlaySnapshot(
                v4: 4, v6: nil, resolvers: ["192.0.2.53"], interfaceNames: ["en0"], interfaceV4Name: "en0", ipv4Router: "192.0.2.253",
            ),
            satisfied: true,
        ))
        #expect(stack.model.owned.isEmpty, "the routes stay withdrawn while the window is open")
        try await stack.controller.closeCaptiveWindow()
        #expect(stack.journal.snapshot().resources.first?.canaryRoute?.router == "192.0.2.253")
        let scoped = stack.model.owned.filter { $0.scope == 4 }
        #expect(scoped.count == 3)
        #expect(scoped.allSatisfy { $0.gatewayAddress == "192.0.2.253" })
        #expect(await stack.controller.status.phase == .active(generation))
        #expect(await stack.controller.status.protection == .protected)
        await stack.controller.cancelBackgroundWork()
    }

    @Test
    func `the window shows again once the network can be read again`() async throws {
        let (harness, window) = try await signIn(engine: true)
        await harness.controller.monitoringFailed()
        #expect(await harness.controller.status.protection == .unknown)
        await harness.controller.monitoringRecovered()
        #expect(await harness.controller.status.protection == .captiveWindow(expires: window.expiresAtWall))
        await harness.controller.cancelBackgroundWork()
    }
}

/// What the service publishes, and when, for a tunnel nothing is asked of.
@Suite(.timeLimit(.minutes(1)))
private struct StatusPublicationRestTests {
    @Test
    func `a second failed read of the same network recovers like the first`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); _ = try await harness.start()
        let underlay = FakeUnderlayMonitor()
        let monitoring = DaemonNetworkMonitoring(
            controller: harness.controller, routes: FakeRouteMonitor(), underlay: underlay,
            power: FakePowerMonitor(), login: FakeLoginSessionMonitor(), ownPID: 123, clock: harness.clock,
            readUnderlay: { UnderlayEvent(snapshot: ControllerHarness.underlay, satisfied: true) },
        )
        try await monitoring.start()
        for _ in 0 ..< 2 {
            underlay.send(UnderlayEvent(snapshot: ControllerHarness.underlay, satisfied: false, readFailed: true))
            try await waitForCondition { await harness.controller.status.protection == .unknown }
            try await waitForCondition { harness.clock.pendingSleeps.contains(.milliseconds(500)) }
            harness.clock.advance(.milliseconds(500))
            try await waitForCondition { await harness.controller.status.protection == .protected }
        }
        await monitoring.stop()
    }

    @Test
    func `a tick that finds nothing new publishes nothing`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let epoch = try await harness.start()
        await harness.handshake(epoch)
        let recorder = StatusRecorder(harness.controller.wireEvents.observe())
        for _ in 0 ..< 3 {
            harness.clock.advance(.seconds(5)); try await harness.controller.tick()
        }
        try await recorder.flush(harness.controller)
        #expect(recorder.statuses.count == 1, "only the recorder's own fence")
    }

    @Test
    func `a failed start is an event with its cause`() async throws {
        let harness = try ControllerHarness(killSwitch: false); try await harness.install()
        await #expect(throws: (any Error).self) {
            _ = try await harness.controller.start(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        }
        let status = await harness.controller.status
        #expect(status.phase == .failed(.secretsUnavailable, blockedByPolicy: false, needsSecrets: true))
        #expect(status.protection == .unprotected)
        #expect(status.recentEvents.last?.kind == .failed(.secretsUnavailable))
    }
}
