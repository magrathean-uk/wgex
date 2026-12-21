// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXUI

/// Issue #12: the window, the menu bar and `wgex status` read one assessment, so for any status they name the same state and
/// offer the same next action. The command line cannot import WGEXUI, so this is where the two ends meet.
private struct StatusSourceAgreementTests {
    @Test(arguments: PresentationCases.all)
    func `the status word and next action of the window and menu are the shared assessment's`(_ item: PresentationCase) {
        let context = item.context
        let freshness = context.staleness.freshness
        let silent = context.reporterSilent(for: item.status)
        let assessment = StatusAssessment(
            status: item.status, platform: context.platform.assessed, freshness: freshness, reporterSilent: silent,
        )
        let presentation = item.presentation
        #expect(presentation.action.title == assessment.nextAction.title)
        #expect(ProtectionVerdict(assessment.standing) == presentation.verdict || assessment.standing == .stale)
        let state = MacTunnelState(presentation: presentation, status: item.status)
        // The sign-in word carries a live countdown, so only its prefix is shared.
        if case .signInWindow = state { return }
        #expect(state.word(now: PresentationCases.now) == assessment.stateWord)
    }
}
