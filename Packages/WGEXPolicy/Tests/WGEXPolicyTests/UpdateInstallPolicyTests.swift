// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXPolicy

/// The owner's rule: an update installs only when no tunnel needs the running app and service, or when the user says so.
private struct UpdateInstallPolicyTests {
    private static let generation = Generation.initial

    private static func status(_ phase: TunnelPhase, trial: CutoverState? = nil) -> TunnelStatus {
        var status = TunnelStatus(phase: phase, protection: .unprotected, transport: nil, health: .idle, recentEvents: [])
        status.measuredAt = Date(timeIntervalSince1970: 1_800_000_000)
        status.serviceResponding = true
        status.cutover = trial
        return status
    }

    @Test
    func `an idle tunnel lets the update install, also after a failure that blocks nothing`() {
        #expect(UpdateInstallPolicy.decision(for: Self.status(.idle)) == .install)
        let failed = Self.status(.failed(.busy, blockedByPolicy: false, needsSecrets: false))
        #expect(UpdateInstallPolicy.decision(for: failed) == .install)
    }

    @Test
    func `a running tunnel, a reconnect, a captive window and a kill switch that holds traffic defer the install`() {
        let g = Self.generation
        let running: [TunnelPhase] = [
            .active(g), .reasserting(g, reason: .wake), .captiveWindow(g, expires: .distantFuture),
            .failed(.busy, blockedByPolicy: true, needsSecrets: false),
        ]
        for phase in running {
            #expect(UpdateInstallPolicy.decision(for: Self.status(phase)) == .wait(.tunnelActive), "\(phase)")
        }
    }

    @Test
    func `a tunnel that is connecting or stopping defers the install, so does a service operation in flight`() {
        let g = Self.generation
        for phase: TunnelPhase in [.preparing(g), .configuring(g), .stopping(g, reason: .userRequested)] {
            #expect(UpdateInstallPolicy.decision(for: Self.status(phase)) == .wait(.tunnelConnecting), "\(phase)")
        }
        var busy = Self.status(.idle)
        busy.operationInFlight = true
        #expect(UpdateInstallPolicy.decision(for: busy) == .wait(.tunnelConnecting))
    }

    @Test
    func `an armed trial defers the install even when the tunnel looks idle and even when the user approved`() {
        let armed = Self.status(.idle, trial: .armed(deadline: .distantFuture))
        #expect(UpdateInstallPolicy.decision(for: armed) == .wait(.trialArmed))
        #expect(UpdateInstallPolicy.decision(for: armed, userApproved: true) == .wait(.trialArmed))
        let active = Self.status(.active(Self.generation), trial: .armed(deadline: .distantFuture))
        #expect(UpdateInstallPolicy.decision(for: active, userApproved: true) == .wait(.trialArmed))
        // A confirmed trial is an ordinary tunnel.
        let confirmed = Self.status(.idle, trial: .confirmed)
        #expect(UpdateInstallPolicy.decision(for: confirmed) == .install)
    }

    @Test
    func `a status that was never measured or cannot be reported is not idle`() {
        #expect(UpdateInstallPolicy.decision(for: .unreported) == .wait(.statusUnknown))
        var unavailable = Self.status(.idle)
        unavailable.reportingUnavailable = true
        #expect(UpdateInstallPolicy.decision(for: unavailable) == .wait(.statusUnknown))
    }

    @Test
    func `the user's approval installs over an active, connecting or unknown tunnel`() {
        let g = Self.generation
        for status in [Self.status(.active(g)), Self.status(.preparing(g)), .unreported] {
            #expect(UpdateInstallPolicy.decision(for: status, userApproved: true) == .install)
        }
    }
}
