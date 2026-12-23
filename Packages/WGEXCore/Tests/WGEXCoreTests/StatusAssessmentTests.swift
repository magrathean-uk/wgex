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
    func `a failure that blocks nothing offers reconnect, as the same failure unverified does`() {
        let failed = status(.failed(.timedOut, blockedByPolicy: false, needsSecrets: false), .unprotected)
        for platform in StatusAssessment.Platform.allCases {
            let assessment = StatusAssessment(status: failed, platform: platform)
            #expect(assessment.standing == .unprotected && assessment.nextAction == .reconnect)
            #expect(assessment.stateWord == StatusWords.notProtected)
        }
        #expect(StatusAssessment(status: status(.idle, .unprotected), platform: .mac).nextAction == .connect)
    }

    @Test
    func `an unverified status from a responding service follows the phase, a silent one only offers a new check`() {
        let failed = status(.failed(.timedOut, blockedByPolicy: false, needsSecrets: false), .unknown)
        #expect(StatusAssessment(status: failed, platform: .mac).nextAction == .reconnect)
        #expect(StatusAssessment(status: failed, platform: .mac, reporterSilent: true).nextAction == .checkAgain)
        #expect(StatusAssessment(status: status(.idle, .unknown, responding: false), platform: .mac).nextAction == .checkAgain)
    }

    @Test
    func `a tunnel on its way up reads as that on iPhone and iPad without a claim, and stays unverified on the Mac`() {
        let connecting = status(.preparing(generation), .unknown, responding: false)
        let reconnecting = status(.reasserting(generation, reason: .pathChanged), .unknown, responding: false)
        #expect(StatusAssessment(status: connecting, platform: .iOS).standing == .connecting)
        #expect(StatusAssessment(status: connecting, platform: .iOS).nextAction == .cancel)
        #expect(StatusAssessment(status: reconnecting, platform: .iOS).stateWord == StatusWords.reconnectingState)
        #expect(StatusAssessment(status: status(.active(generation), .unknown), platform: .iOS).standing == .unverified)
        #expect(StatusAssessment(status: connecting, platform: .mac).standing == .unverified)
        #expect(StatusAssessment(status: reconnecting, platform: .mac).standing == .unverified)
        #expect(StatusAssessment(status: connecting, platform: .iOS, freshness: .stale).standing == .stale)
    }

    @Test
    func `a stopping tunnel offers disconnect and says it is deactivating`() {
        let stopping = status(.stopping(generation, reason: .userRequested), .unprotected)
        let assessment = StatusAssessment(status: stopping, platform: .mac)
        #expect(assessment.nextAction == .disconnect && assessment.stateWord == StatusWords.deactivating)
    }

    @Test
    func `a tunnel whose server has not answered yet is waiting, not active, and can be disconnected`() {
        var waiting = status(.active(generation), .protected)
        waiting.health.level = .degraded(reason: TunnelHealth.awaitingFirstHandshake)
        let assessment = StatusAssessment(status: waiting, platform: .mac)
        #expect(assessment.standing == .connecting && assessment.nextAction == .disconnect)
        #expect(assessment.headline == StatusWords.waitingForServer && assessment.stateWord == StatusWords.activating)
        waiting.health = TunnelHealth(level: .healthy, lastHandshake: Date(), rxRate: 0, txRate: 0)
        #expect(StatusAssessment(status: waiting, platform: .mac).standing == .active)
        // Only the filter's own state is claimed while it fails: the missing answer never hides a missing protection.
        waiting.health.level = .degraded(reason: TunnelHealth.awaitingFirstHandshake); waiting.health.lastHandshake = nil
        waiting.protection = .unknown
        #expect(StatusAssessment(status: waiting, platform: .mac).standing == .unverified)
    }

    @Test
    func `a status is claimable only with a fresh measurement and the evidence its policy needs`() {
        var status = status(.active(generation), .protected)
        status.policyEnforcing = true; status.killSwitchActive = true
        status.measuredAtContinuous = 100; status.verifiedAt = Date(); status.verifiedAtContinuous = 81
        #expect(status.claimable(at: 100) == status)
        #expect(StatusAssessment(status: status.claimable(at: 100), platform: .mac).standing == .active)
        // The daemon stamps a reply anew, but the packet filter was last checked twenty seconds ago.
        let expired = status.claimable(at: 101)
        #expect(expired.protection == .unknown && expired.killSwitchActive == nil && expired.verificationExpired)
        #expect(StatusAssessment(status: expired, platform: .mac).standing == .unverified)
        status.verifiedAtContinuous = 114
        #expect(status.claimable(at: 115).protection == .unknown)
        #expect(TunnelStatus.idle.claimable(at: 1000) == .idle)
    }
}
