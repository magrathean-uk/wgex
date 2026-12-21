// SPDX-License-Identifier: MIT

import Foundation
import Testing
@testable import WGEXCore

/// The four states a status line must keep apart (issue #12), and the action each offers.
private struct StatusAssessmentTests {
    private let generation = Generation(rawValue: 3)

    private func status(_ phase: TunnelPhase, _ protection: ProtectionState, responding: Bool = true) -> TunnelStatus {
        var status = TunnelStatus(phase: phase, protection: protection, transport: nil, health: .idle, recentEvents: [])
        status.serviceResponding = responding
        return status
    }

    @Test
    func `active, blocked, unverified and stale are four different states with their own next action`() {
        let active = StatusAssessment(status: status(.active(generation), .protected), platform: .mac)
        let blocked = StatusAssessment(
            status: status(.failed(.timedOut, blockedByPolicy: true, needsSecrets: false), .blocked), platform: .mac,
        )
        let unverified = StatusAssessment(status: status(.active(generation), .unknown), platform: .mac, reporterSilent: true)
        let stale = StatusAssessment(status: status(.active(generation), .protected), platform: .mac, freshness: .stale)
        #expect([active, blocked, unverified, stale].map(\.standing) == [.active, .blocked, .unverified, .stale])
        #expect([active, blocked, unverified, stale].map(\.nextAction) == [.disconnect, .disconnect, .checkAgain, .checkAgain])
        #expect(Set([active, blocked, unverified, stale].map(\.headline)).count == 4)
        // A stale report never shows a state word that claims anything.
        #expect(stale.stateWord == StatusWords.unknown)
    }

    @Test
    func `a blocked status offers reconnect, and Apple TV never claims a kill switch`() {
        let blocked = status(.idle, .blocked)
        #expect(StatusAssessment(status: blocked, platform: .mac).nextAction == .reconnect)
        #expect(StatusAssessment(status: blocked, platform: .tvOS).standing == .unverified)
    }

    @Test
    func `an unverified status from a responding service follows the phase, a silent one only offers a new check`() {
        let failed = status(.failed(.timedOut, blockedByPolicy: false, needsSecrets: false), .unknown)
        #expect(StatusAssessment(status: failed, platform: .mac).nextAction == .reconnect)
        #expect(StatusAssessment(status: failed, platform: .mac, reporterSilent: true).nextAction == .checkAgain)
        #expect(StatusAssessment(status: status(.idle, .unknown, responding: false), platform: .mac).nextAction == .checkAgain)
    }

    @Test
    func `a stopping tunnel offers disconnect and says it is deactivating`() {
        let stopping = status(.stopping(generation, reason: .userRequested), .unprotected)
        let assessment = StatusAssessment(status: stopping, platform: .mac)
        #expect(assessment.nextAction == .disconnect && assessment.stateWord == StatusWords.deactivating)
    }
}
