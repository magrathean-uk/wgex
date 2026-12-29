// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXUI

private struct IOSStatusPresentationTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test(arguments: [
        (TunnelPhase.preparing(Generation(rawValue: 1)), ProtectionVerdict.connecting, ProtectionAction.cancel),
        (.configuring(Generation(rawValue: 1)), .connecting, .cancel),
        (.reasserting(Generation(rawValue: 1), reason: .pathChanged), .reasserting, .disconnect),
    ])
    func `transitions keep mac v2 neutral colour and existing consequences`(
        phase: TunnelPhase, verdict: ProtectionVerdict, action: ProtectionAction,
    ) {
        var status = TunnelStatus.idle
        status.phase = phase
        let value = IOSStatusPresentation(status: status, userInitiated: false, now: now)
        #expect(value.protection.colour == .unknown)
        #expect(value.protection.verdict == verdict)
        #expect(value.protection.action == action)
        #expect(!value.protection.secondary.isEmpty)
    }

    @Test func `stale evidence withdraws the last confirmation`() {
        var status = TunnelStatus.idle
        status.phase = .active(Generation(rawValue: 1))
        status.protection = .protected
        let fresh = IOSStatusPresentation(status: status, userInitiated: false, now: now)
        #expect(!fresh.protection.isStale)
        let stale = IOSStatusPresentation(
            status: status,
            userInitiated: false,
            now: now,
            staleness: .stale(since: now.addingTimeInterval(-60)),
        )
        #expect(stale.protection.isStale)
        #expect(stale.protection.colour == .unknown)
        #expect(stale.protection.verdict == .stale)
        #expect(stale.protection.secondary == UserStrings.staleReport(UIFormat.ago(now.addingTimeInterval(-60), now: now)))
    }

    @Test func `iOS rejects a Mac captive window protection claim`() {
        var status = TunnelStatus.idle
        status.phase = .captiveWindow(Generation(rawValue: 1), expires: now.addingTimeInterval(60))
        status.protection = .captiveWindow(expires: now.addingTimeInterval(60))
        let value = IOSStatusPresentation(status: status, userInitiated: false, now: now)
        #expect(value.protection.verdict == .unknown)
    }

    @Test func `unknown protection explains extension unavailable`() {
        var status = TunnelStatus.idle
        status.phase = .active(Generation(rawValue: 1))
        status.protection = .unknown
        let value = IOSStatusPresentation(status: status, userInitiated: false, now: now)
        #expect(value.protection.secondary == MacStrings.vpnExtensionStatusIsUnavailable)
    }
}
