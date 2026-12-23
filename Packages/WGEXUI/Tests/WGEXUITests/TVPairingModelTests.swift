// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
// The pairing model is compiled for tvOS and the host only; the iPhone and iPad app does not carry it.
#if !os(iOS)
    import Foundation
    import Observation
    import Testing
    import WGEXTesting
    import WGEXUI

    @MainActor
    internal struct TVPairingModelTests {
        @Test internal func `countdown expiry and renewal`() async {
            let clock = FakeClock()
            let receiver = TVFakePairingReceiver(value: TVPairingSnapshot(payload: "fixture"))
            let model = TVPairingModel(receiver: receiver, now: { clock.now.offset })
            await model.newCode()
            #expect(model.secondsRemaining == 120)
            clock.advance(by: .milliseconds(118_500)); await model.refresh()
            #expect(model.secondsRemaining == 2)
            clock.advance(by: .milliseconds(1500)); await model.refresh()
            #expect(model.snapshot.stage == .expired && model.secondsRemaining == 0)
            #expect(receiver.stopped)
            #expect(model.snapshot.payload.isEmpty)
            await model.newCode()
            #expect(model.secondsRemaining == 120 && !receiver.stopped)
            await model.stop()
            #expect(receiver.stopped && model.snapshot.stage == .stopped)
            receiver.value.stage = .expired
            await model.newCode(); await model.refresh()
            #expect(model.secondsRemaining == 0 && model.snapshot.stage == .expired)
        }

        @Test internal func `polling an unchanged pairing state publishes nothing`() async {
            let clock = FakeClock()
            let receiver = TVFakePairingReceiver(value: TVPairingSnapshot(payload: "wgex-pair://v2/abc/key"))
            let model = TVPairingModel(receiver: receiver, now: { clock.now.offset })
            await model.newCode()
            // One tracking per step, so an earlier unfired one cannot be counted again.
            func published(_ step: () async -> Void) async -> Bool {
                nonisolated(unsafe) var fired = false
                withObservationTracking { _ = model.snapshot; _ = model.secondsRemaining } onChange: { fired = true }
                await step()
                return fired
            }
            for _ in 0 ..< 5 { #expect(await !published { await model.refresh() }) }
            #expect(await published { clock.advance(by: .seconds(1)); await model.refresh() })
            #expect(model.secondsRemaining == 119)
            #expect(await published { receiver.value.stage = .confirmSAS; await model.refresh() })
        }

        @Test internal func `a failed attempt keeps a code that still works on screen`() async {
            let receiver = TVFakePairingReceiver(value: TVPairingSnapshot(payload: "wgex-pair://v2/abc/key"))
            let model = TVPairingModel(receiver: receiver)
            await model.newCode()
            receiver.value.payload = "wgex-pair://v2/abc/key"
            receiver.value.attempts = 1; receiver.value.lastAttemptFailed = true
            await model.refresh()
            #expect(model.snapshot.stage == .waiting && model.snapshot.isLive && model.snapshot.lastAttemptFailed)
            #expect(model.snapshot.payload == "wgex-pair://v2/abc/key")
            receiver.value.stage = .failed; await model.refresh()
            #expect(!model.snapshot.isLive)
        }

        @Test internal func `sas acceptance and attempt budget`() async {
            let receiver = TVFakePairingReceiver(value: TVPairingSnapshot(stage: .confirmSAS, sas: "123456", attempts: 3))
            let model = TVPairingModel(receiver: receiver)
            await model.newCode()
            #expect(model.canConfirm)
            await model.confirm(true)
            #expect(receiver.confirmations == [true])
            #expect(model.snapshot.stage == .receiving)
            receiver.value.stage = .failed; await model.refresh()
            #expect(model.snapshot.stage == .exhausted)
            #expect(!model.canConfirm)
        }

        @Test internal func `malformed SAS and decline and overwrite`() async {
            let receiver = TVFakePairingReceiver(value: TVPairingSnapshot(stage: .confirmSAS, sas: "12x456", attempts: 1))
            let model = TVPairingModel(receiver: receiver)
            await model.newCode(); await model.confirm(true)
            #expect(receiver.confirmations.isEmpty)
            receiver.value.sas = "654321"; await model.refresh(); await model.confirm(false)
            #expect(receiver.confirmations == [false])
            receiver.value.stage = .overwrite; await model.refresh(); await model.overwrite(false)
            #expect(model.snapshot.stage == .failed)
        }

        @Test internal func `expiry rejects confirmation without A timer tick`() async {
            let clock = FakeClock()
            let receiver = TVFakePairingReceiver(value: TVPairingSnapshot(stage: .confirmSAS, sas: "123456", attempts: 1))
            let model = TVPairingModel(receiver: receiver, now: { clock.now.offset })
            await model.newCode()
            clock.advance(by: .seconds(120))
            await model.confirm(true)
            #expect(receiver.confirmations.isEmpty)
            #expect(model.snapshot.stage == .expired)
        }

        @Test internal func `fourth attempt cannot be accepted`() async {
            let receiver = TVFakePairingReceiver(value: TVPairingSnapshot(stage: .confirmSAS, sas: "123456", attempts: 4))
            let model = TVPairingModel(receiver: receiver)
            await model.newCode(); await model.confirm(true)
            #expect(receiver.confirmations.isEmpty)
            #expect(!model.canConfirm)
        }
    }
#endif
