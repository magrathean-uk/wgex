// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if DEBUG || WGEX_LAB_BUILD
    import Foundation
    import Testing
    @testable import WGEX
    import WGEXCore
    import WGEXTesting
    import WGEXUI

    private struct ScriptedProbes: IOSSelfTestProbing {
        var answers: IOSSelfTestProbeOutcome
        func resolve(host _: String, server _: String, timeout _: Duration) async -> IOSSelfTestProbeOutcome { answers }
        func head(host _: String, timeout _: Duration) async -> IOSSelfTestProbeOutcome { answers }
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
            model.readStatistics = {
                try TunnelStatistics(
                    generation: 1, sampledAt: .now, interfaceName: "utun1", listenPort: nil,
                    peers: [PeerStatistics(
                        publicKey: PrivateKey.generate().publicKey(), endpoint: nil, lastHandshake: .now,
                        rxBytes: 10, txBytes: 10, persistentKeepalive: nil,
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
    }
#endif
