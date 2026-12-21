// SPDX-License-Identifier: MIT
import Testing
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
        #expect(MacFirstConnectSelfTest.outcome(.couldNotRun(MacErrorCopy(.service))) == .interrupted(reason: MacErrorCopy(.service).title))
    }
}
