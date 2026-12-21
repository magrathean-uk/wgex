// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore

    /// A downloaded update installs only on the policy's say or the user's OK; the controller holds Sparkle's install block.
    @MainActor
    private struct MacUpdateControllerTests {
        private final class Calls {
            var installs = 0
            var confirms = 0
            var explanations = 0
            var relaunches = 0
            var discards = 0
            /// Idle timers the controller asked for; `fire` plays them in order, as the clock would.
            var timers: [@MainActor () -> Void] = []

            @MainActor
            func fire() {
                let due = timers
                timers = []
                for timer in due { timer() }
            }
        }

        private static func status(_ phase: TunnelPhase, trial: CutoverState? = nil) -> TunnelStatus {
            var status = TunnelStatus(phase: phase, protection: .unprotected, transport: nil, health: .idle, recentEvents: [])
            status.measuredAt = Date(timeIntervalSince1970: 1_800_000_000)
            status.cutover = trial
            return status
        }

        private static func controller(_ calls: Calls, approve: Bool = true) -> MacUpdateController {
            let controller = MacUpdateController(
                after: { _, work in calls.timers.append(work) },
                confirm: { _ in calls.confirms += 1; return approve },
                explain: { _ in calls.explanations += 1 },
                discardRemnants: { calls.discards += 1 },
            )
            controller.updateReady(version: "2026.12.1") { calls.installs += 1 }
            return controller
        }

        @Test
        func `a downloaded update waits through an active tunnel and installs once the tunnel is idle`() {
            let calls = Calls()
            let controller = Self.controller(calls)
            #expect(controller.readyVersion == "2026.12.1")
            #expect(calls.installs == 0, "no status yet is not idle")
            controller.receive(status: Self.status(.active(.initial)), userIsBusy: false)
            controller.receive(status: Self.status(.preparing(.initial)), userIsBusy: false)
            #expect(calls.installs == 0)
            controller.receive(status: Self.status(.idle), userIsBusy: false)
            #expect(calls.installs == 0, "an idle moment is not enough until it has lasted")
            calls.fire()
            #expect(calls.installs == 1)
            controller.receive(status: Self.status(.idle), userIsBusy: false)
            calls.fire()
            #expect(calls.installs == 1, "the install block runs once")
            #expect(controller.readyVersion == nil)
        }

        @Test
        func `an idle tunnel does not install under an open editor until the work is closed`() {
            let calls = Calls()
            let controller = Self.controller(calls)
            controller.receive(status: Self.status(.idle), userIsBusy: true)
            calls.fire()
            #expect(calls.installs == 0)
            controller.receive(status: Self.status(.idle), userIsBusy: false)
            calls.fire()
            #expect(calls.installs == 1)
        }

        @Test
        func `a Connect click right after an idle moment cancels the pending install`() {
            let calls = Calls()
            let controller = Self.controller(calls)
            controller.receive(status: Self.status(.idle), userIsBusy: false)
            // The click arrives (a connection request is pending) before the delay is over: the first timer is stale.
            controller.receive(status: Self.status(.idle), userIsBusy: true)
            controller.receive(status: Self.status(.idle), userIsBusy: false)
            #expect(calls.timers.count == 2)
            let stale = calls.timers[0]
            stale()
            #expect(calls.installs == 0, "the delay restarted with the click, so the first timer does nothing")
            controller.receive(status: Self.status(.active(.initial)), userIsBusy: false)
            calls.fire()
            #expect(calls.installs == 0, "a tunnel that came up in the meantime keeps the update waiting")
            controller.receive(status: Self.status(.idle), userIsBusy: false)
            calls.fire()
            #expect(calls.installs == 1)
        }

        @Test
        func `Sparkle's relaunch is held only while the policy waits even with the user's OK`() {
            let calls = Calls()
            let controller = MacUpdateController(after: { _, work in calls.timers.append(work) })
            let relaunch = { calls.relaunches += 1 }
            controller.receive(status: Self.status(.active(.initial)), userIsBusy: false)
            #expect(!controller.postponeRelaunch(relaunch), "the user clicked Install; a running tunnel does not hold it")

            controller.receive(status: Self.status(.idle, trial: .armed(deadline: .distantFuture)), userIsBusy: false)
            #expect(controller.postponeRelaunch(relaunch), "an armed trial holds the relaunch")
            controller.receive(status: Self.status(.idle, trial: .armed(deadline: .distantFuture)), userIsBusy: true)
            #expect(calls.relaunches == 0)
            controller.receive(status: Self.status(.idle), userIsBusy: false)
            #expect(calls.relaunches == 1, "released as soon as the trial is over, without the idle delay")
            controller.receive(status: Self.status(.idle), userIsBusy: false)
            #expect(calls.relaunches == 1)
        }

        @Test
        func `an uninstall drops the waiting update and removes what Sparkle left`() {
            let calls = Calls()
            let controller = Self.controller(calls)
            controller.receive(status: Self.status(.idle), userIsBusy: false)
            controller.discardForUninstall()
            calls.fire()
            controller.receive(status: Self.status(.idle), userIsBusy: false)
            calls.fire()
            #expect(calls.installs == 0 && calls.discards == 1 && controller.readyVersion == nil)
        }

        @Test
        func `the user's OK installs over a running tunnel, declining leaves the update waiting`() {
            let declined = Calls()
            let waiting = Self.controller(declined, approve: false)
            waiting.receive(status: Self.status(.active(.initial)), userIsBusy: false)
            waiting.installReadyUpdate()
            #expect(declined.confirms == 1 && declined.installs == 0 && waiting.readyVersion != nil)

            let approved = Calls()
            let installing = Self.controller(approved)
            installing.receive(status: Self.status(.active(.initial)), userIsBusy: false)
            installing.installReadyUpdate()
            #expect(approved.confirms == 1 && approved.installs == 1)
        }

        @Test
        func `an armed trial blocks the install, also the user's OK, and nothing is asked`() {
            let calls = Calls()
            let controller = Self.controller(calls)
            controller.receive(status: Self.status(.idle, trial: .armed(deadline: .distantFuture)), userIsBusy: false)
            controller.installReadyUpdate()
            #expect(calls.installs == 0 && calls.confirms == 0 && calls.explanations == 1)
            #expect(controller.readyVersion != nil)
        }
    }
#endif
