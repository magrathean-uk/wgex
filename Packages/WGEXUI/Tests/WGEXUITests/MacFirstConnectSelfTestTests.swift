// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXDaemonProtocol
    @testable import WGEXUI

    /// The daemon's self-test result as the migration flow reads it. The flow keeps the tunnel's kill-switch choice and the
    /// "remove the old setup" suggestion for a pass only, so a rolled-back or unfinished test must never read as one.
    private struct MacFirstConnectSelfTestTests {
        private static func result(
            handshake: SelfTestStepOutcome = .passed, dns: SelfTestStepOutcome = .passed,
            traffic: SelfTestStepOutcome = .passed, disconnected: Bool = false,
        ) -> SelfTestResult {
            SelfTestResult(
                handshake: handshake, dns: dns, traffic: traffic, fallback: .notApplicable(.notNeeded), elapsedSeconds: 7,
                disconnected: disconnected,
            )
        }

        @Test func `a pass is a pass, a rolled-back failure names its first failed step, an unconfirmed one is interrupted`() {
            #expect(MacFirstConnectSelfTest.outcome(.passed(Self.result())) == .passed)

            let rolledBack = Self.result(
                handshake: .failed(.noHandshake),
                dns: .notApplicable(.notAttempted),
                traffic: .notApplicable(.notAttempted),
                disconnected: true,
            )
            #expect(MacFirstConnectSelfTest.outcome(.failed(rolledBack)) == .failed(reason: "no handshake with the server"))
            // The first failed step in the daemon's order is the cause, not a later one.
            let twoFailures = Self.result(dns: .failed(.dnsNoAnswer), traffic: .failed(.noTraffic), disconnected: true)
            #expect(MacFirstConnectSelfTest.outcome(.failed(twoFailures)) == .failed(reason: "the tunnel's DNS didn't answer"))

            // The daemon did not report the rollback: no claim that it happened.
            let notRolledBack = Self.result(traffic: .failed(.timedOut), disconnected: false)
            #expect(MacFirstConnectSelfTest.outcome(.failed(notRolledBack)) == .interrupted(reason: "the test ran out of time"))
            // No verdict at all.
            let noVerdict = MacFirstConnectSelfTest.outcome(.couldNotRun(MacErrorCopy(.service)))
            #expect(noVerdict == .interrupted(reason: MacErrorCopy(.service).title))
        }

        @Test func `a start the service refused for another VPN is its own outcome, not an interruption`() {
            #expect(MacFirstConnectSelfTest.outcome(.couldNotRun(MacErrorCopy(tunnel: .anotherVPNActive))) == .anotherVPNActive)
        }

        @Test func `a trial the daemon did not arm is no verdict: the tunnel's own handshake decides`() {
            #expect(MacFirstConnectSelfTest.outcome(.notArmed) == .notRun)
        }

        /// Records what the conformer asked for, and holds the prepare or the trial until the test lets it go.
        private actor Calls {
            var trials = 0, ends = 0, finishes = 0
            /// Clean-up calls that ran in a cancelled task: the daemon client sends nothing for those.
            var dropped = 0
            private(set) var holding = false
            private var gate: CheckedContinuation<Void, Never>?
            func hold() async { holding = true; await withCheckedContinuation { gate = $0 } }
            func trial() async { trials += 1; await hold() }
            /// A trial where none belongs: counted and not held, so that the test can end and report it.
            func unexpectedTrial() { trials += 1 }
            func end() { ends += 1; dropped += Task.isCancelled ? 1 : 0 }
            func finish() { finishes += 1; dropped += Task.isCancelled ? 1 : 0 }
            /// The first status read waits to be released.
            func finishHeldOnce() async { finish(); if finishes == 1 { await hold() } }
            func release() { gate?.resume(); gate = nil }
        }

        @Test func `Cancel Test during the trial ends it and reports cancelled, even when the trial went on to pass`() async {
            let calls = Calls()
            let passed = Self.result()
            let test = MacFirstConnectSelfTest(
                prepare: {}, trial: { _ in await calls.trial(); return .passed(passed) }, finish: { await calls.finish() },
                end: { _ in await calls.end() },
            )
            let id = UUID()
            let running = Task { await test.run(profileID: id) }
            while await calls.trials == 0 { await Task.yield() }
            // What the flow does: cancel the task, ask the seam to end what it has going, let the daemon answer.
            running.cancel()
            await test.cancel(profileID: id)
            await calls.release()
            #expect(await running.value == .cancelled)
            // Ended once by the cancel and once more after the trial's answer: the tunnel must not stay up.
            #expect(await calls.ends == 2)
            #expect(await calls.finishes == 1)
            #expect(await calls.dropped == 0)
        }

        @Test func `Cancel Test during the last status read wins over a pass`() async {
            let calls = Calls()
            let passed = Self.result()
            let test = MacFirstConnectSelfTest(
                prepare: {}, trial: { _ in .passed(passed) }, finish: { await calls.finishHeldOnce() }, end: { _ in await calls.end() },
            )
            let id = UUID()
            let running = Task { await test.run(profileID: id) }
            while await !calls.holding { await Task.yield() }
            running.cancel()
            await test.cancel(profileID: id)
            await calls.release()
            #expect(await running.value == .cancelled)
            #expect(await calls.ends == 2)
            #expect(await calls.finishes == 2)
            #expect(await calls.dropped == 0)
        }

        @Test func `Cancel Test while the earlier connection is being stopped means the trial never starts`() async {
            let calls = Calls()
            let passed = Self.result()
            let test = MacFirstConnectSelfTest(
                prepare: { await calls.hold() }, trial: { _ in await calls.unexpectedTrial(); return .passed(passed) },
                finish: { await calls.finish() }, end: { _ in await calls.end() },
            )
            let running = Task { await test.run(profileID: UUID()) }
            while await !calls.holding { await Task.yield() }
            running.cancel()
            await calls.release()
            #expect(await running.value == .cancelled)
            #expect(await calls.trials == 0)
            #expect(await calls.finishes == 1)
            #expect(await calls.dropped == 0)
        }
    }
#endif
