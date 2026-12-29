// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if DEBUG || WGEX_LAB_BUILD
    import Foundation
    import NetworkExtension
    import Synchronization
    import Testing
    @testable import WGEX
    import WGEXCore
    import WGEXTesting
    import WGEXUI

    private struct ScriptedProbes: IOSSelfTestProbing {
        var answers: IOSSelfTestProbeOutcome
        func resolve(host _: String, server _: String, timeout _: Duration) async -> IOSSelfTestProbeOutcome { answers }
        func addresses(host _: String, timeout _: Duration) async -> [String] { ["198.51.100.7"] }
        func head(host _: String, address _: String, timeout _: Duration) async -> IOSSelfTestProbeOutcome { answers }
        func nudge(address _: String) async {}
    }

    /// Holds its address lookup until released, also when the run is cancelled; its request then times out.
    private struct HeldProbes: IOSSelfTestProbing {
        let reached: AsyncStream<Void>.Continuation
        let held: AsyncStream<Void>
        func resolve(host _: String, server _: String, timeout _: Duration) async -> IOSSelfTestProbeOutcome { .noAnswer }
        func addresses(host _: String, timeout _: Duration) async -> [String] {
            reached.finish()
            await Task.detached { for await _ in held {} }.value
            return ["198.51.100.7"]
        }

        func head(host _: String, address _: String, timeout _: Duration) async -> IOSSelfTestProbeOutcome { .timedOut }
        func nudge(address _: String) async {}
    }

    /// What the app does with the self-test's verdict, and what it watches after setup, on the fake backend.
    @MainActor @Suite(.serialized)
    private struct IOSFirstConnectModelTests {
        private func migrated(_ model: AppModel) -> UUID {
            let id = model.profiles[0].id
            var run = IOSMigrationProgress(existing: [])
            run.chooseKillSwitch(true, imported: [id])
            run.complete()
            model.migration = run
            model.selfTestTiming = (.milliseconds(400), .milliseconds(50))
            let received = Mutex(UInt64(0))
            model.readStatistics = {
                let rxBytes: UInt64 = received.withLock { $0 += 10; return $0 }
                return try TunnelStatistics(
                    generation: 1, sampledAt: .now, interfaceName: "utun1", listenPort: nil,
                    peers: [PeerStatistics(
                        publicKey: PrivateKey.generate().publicKey(), endpoint: nil, lastHandshake: .now,
                        rxBytes: rxBytes, txBytes: 10, persistentKeepalive: nil,
                    )],
                )
            }
            return id
        }

        @Test
        func `a failed test disconnects the tunnel, warns, and leaves the kill switch unsaved`() async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home"])
            let id = migrated(model)
            model.selfTestProbes = ScriptedProbes(answers: .noAnswer)
            await model.setTunnel(id, on: true)
            try await TunnelListSupport.until { model.isTunnelOn(id) }
            await model.runSelfTest(id, connectionStart: .now - 60)
            #expect(fake.calls.contains(.stop(id)))
            #expect(model.selfTestFailure?.disconnected == true && model.selfTestProgress == nil)
            #expect(model.selfTestFailure?.profileID == id && model.selfTestProfileID == nil, "the notice names its tunnel")
            #expect(model.migration?.selfTestDue(for: id) == true, "a failed tunnel is tested again at its next connection")
            #expect(model.profiles[0].protection.killSwitch == false)
            await TunnelListSupport.finish(model, runner)
        }

        @Test
        func `a passed test is recorded and the tunnel stays up`() async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home"])
            let id = migrated(model)
            model.selfTestProbes = ScriptedProbes(answers: .success)
            await model.setTunnel(id, on: true)
            try await TunnelListSupport.until { model.isTunnelOn(id) }
            await model.runSelfTest(id, connectionStart: .now - 60)
            #expect(model.migration?.selfTestDue(for: id) == false && model.selfTestFailure == nil)
            #expect(!fake.calls.contains(.stop(id)))
            await TunnelListSupport.finish(model, runner)
        }

        @Test
        func `a cancelled test judges nothing and the tunnel is tested again`() async throws {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home"])
            let id = migrated(model)
            model.selfTestProbes = ScriptedProbes(answers: .noAnswer)
            await model.setTunnel(id, on: true)
            try await TunnelListSupport.until { model.isTunnelOn(id) }
            let test = Task { await model.runSelfTest(id, connectionStart: .now - 60) }
            test.cancel()
            await test.value
            #expect(model.selfTestFailure == nil && model.selfTestProgress == nil)
            #expect(model.migration?.selfTestDue(for: id) == true && !fake.calls.contains(.stop(id)))
            await TunnelListSupport.finish(model, runner)
        }

        @Test
        func `a cancelled run that reports late does not replace a newer run's progress`() async throws {
            let (model, _, runner) = try await TunnelListSupport.rig(["Home"])
            let id = migrated(model)
            await model.setTunnel(id, on: true)
            try await TunnelListSupport.until { model.isTunnelOn(id) }
            let (reached, signal) = AsyncStream<Void>.makeStream()
            let (held, release) = AsyncStream<Void>.makeStream()
            model.selfTestTiming = (.seconds(60), .seconds(30))
            model.selfTestProbes = HeldProbes(reached: signal, held: held)
            let older = Task { await model.runSelfTest(id, connectionStart: .now - 60) }
            for await _ in reached {}
            older.cancel()
            model.selfTestProbes = ScriptedProbes(answers: .success)
            // The newer run's web request brings nothing on a constant count, and the run waits to try again.
            model.readStatistics = {
                try TunnelStatistics(
                    generation: 1, sampledAt: .now, interfaceName: "utun1", listenPort: nil,
                    peers: [PeerStatistics(
                        publicKey: PrivateKey.generate().publicKey(), endpoint: nil, lastHandshake: .now,
                        rxBytes: 10, txBytes: 10, persistentKeepalive: nil,
                    )],
                )
            }
            let newer = Task { await model.runSelfTest(id, connectionStart: .now - 60) }
            try await TunnelListSupport.until { model.selfTestProgress?.traffic == .failed(.noTraffic) }
            release.finish()
            await older.value
            #expect(model.selfTestProgress?.traffic == .failed(.noTraffic))
            #expect(model.selfTestProfileID == id)
            newer.cancel()
            await newer.value
            await TunnelListSupport.finish(model, runner)
        }

        @Test
        func `the takeover banner shows when WGEX's configuration was disabled and clears when it is back`() async throws {
            let (model, _, runner) = try await TunnelListSupport.rig(["Home"])
            let id = model.profiles[0].id
            model.requestedProfileID = id
            model.manualStopRequested = false
            func inputs(enabled: Bool, _ status: IOSVPNTakeover.Status) -> TakeoverInputs {
                TakeoverInputs(
                    readings: { [.init(profileID: id, isEnabled: enabled, isOnDemandEnabled: false, status: status)] },
                    otherVPNSeemsActive: { false },
                )
            }
            model.takeoverInputs = inputs(enabled: false, .disconnected)
            await model.checkTakeover()
            #expect(model.takeoverNotice == .init(profileID: id, cause: .configurationDisabled))
            model.takeoverInputs = inputs(enabled: true, .connected)
            await model.checkTakeover()
            #expect(model.takeoverNotice == nil)
            // Turning the tunnel off on purpose is not a takeover.
            model.takeoverInputs = inputs(enabled: false, .disconnected)
            model.manualStopRequested = true
            await model.checkTakeover()
            #expect(model.takeoverNotice == nil)
            await TunnelListSupport.finish(model, runner)
        }

        @Test(arguments: [true, false])
        func `a takeover check that finishes late does not replace the result of a newer one`(newerIsConnected: Bool) async throws {
            let (model, _, runner) = try await TunnelListSupport.rig(["Home"])
            let id = model.profiles[0].id
            model.requestedProfileID = id
            model.manualStopRequested = false
            model.watch.takeoverCoalescing = .zero
            func inputs(connected: Bool, hint: @escaping @Sendable () async -> Void = {}) -> TakeoverInputs {
                TakeoverInputs(
                    readings: {
                        [.init(
                            profileID: id,
                            isEnabled: connected,
                            isOnDemandEnabled: false,
                            status: connected ? .connected : .disconnected,
                        )]
                    },
                    otherVPNSeemsActive: { await hint(); return false },
                )
            }
            // The older check has read the configurations and waits for its hint.
            let (reached, signal) = AsyncStream<Void>.makeStream()
            let (held, release) = AsyncStream<Void>.makeStream()
            model.takeoverInputs = inputs(connected: !newerIsConnected, hint: {
                signal.finish()
                for await _ in held {}
            })
            let older = Task { await model.checkTakeover() }
            for await _ in reached {}
            model.takeoverInputs = inputs(connected: newerIsConnected)
            await model.checkTakeover()
            let expected = newerIsConnected ? nil : IOSVPNTakeover.Notice(profileID: id, cause: .configurationDisabled)
            #expect(model.takeoverNotice == expected)
            release.finish()
            await older.value
            #expect(model.takeoverNotice == expected)
            await TunnelListSupport.finish(model, runner)
        }

        @Test
        func `a burst of status changes reads the system's configurations a few times, not once per change`() async throws {
            let (model, _, runner) = try await TunnelListSupport.rig(["Home"])
            model.watch.takeoverCoalescing = .milliseconds(200)
            let reads = Mutex(0)
            model.takeoverInputs = TakeoverInputs(readings: { reads.withLock { $0 += 1 }; return [] }, otherVPNSeemsActive: { false })
            let watcher = Task { await model.watchTakeover() }
            try await TunnelListSupport.until { reads.withLock { $0 } >= 1 }
            for _ in 0 ..< 40 {
                NotificationCenter.default.post(name: .NEVPNStatusDidChange, object: nil)
                NotificationCenter.default.post(name: .NEVPNConfigurationChange, object: nil)
            }
            try await Task.sleep(for: .milliseconds(900))
            watcher.cancel()
            // The first read, then the burst collapsed into one or two more: never one read per notification.
            #expect(reads.withLock { $0 } <= 4)
            await TunnelListSupport.finish(model, runner)
        }
    }
#endif
