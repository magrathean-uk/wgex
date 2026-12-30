// SPDX-License-Identifier: MIT

import Testing
@testable import WGEXUI

private struct IOSOnboardingPlanTests {
    // MARK: Warning gate (#36)

    @Test func `A warning that fits confirms at once`() {
        var gate = WarningGate()
        #expect(!gate.canConfirm)
        gate.observe(WarningScrollMetrics(contentHeight: 300, visibleBottom: 600))
        #expect(gate.canConfirm)
    }

    @Test func `A shorter sheet confirms only when the end is visible`() {
        var gate = WarningGate()
        gate.observe(WarningScrollMetrics(contentHeight: 900, visibleBottom: 500))
        #expect(!gate.canConfirm)
        gate.observe(WarningScrollMetrics(contentHeight: 900, visibleBottom: 850))
        #expect(!gate.canConfirm)
        gate.observe(WarningScrollMetrics(contentHeight: 900, visibleBottom: 899.5))
        #expect(gate.canConfirm)
    }

    @Test func `Empty content proves nothing and the gate stays open once reached`() {
        var gate = WarningGate()
        gate.observe(WarningScrollMetrics(contentHeight: 0, visibleBottom: 0))
        #expect(!gate.canConfirm)
        gate.observe(WarningScrollMetrics(contentHeight: 900, visibleBottom: 900))
        gate.observe(WarningScrollMetrics(contentHeight: 900, visibleBottom: 100))
        #expect(gate.canConfirm)
    }

    @Test func `The warning is grouped by consequence and recovery without losing a paragraph`() {
        let content = WarningContent.forceAllTraffic
        #expect(content.sections.map(\.heading) == [
            PlatformStrings.warningWhatChanges, PlatformStrings.warningWhatCanGoWrong, PlatformStrings.warningHowToRecover,
        ])
        #expect(Set(content.paragraphs).count == 7)
        #expect(content.paragraphs.contains(PlatformStrings.ifYouLoseInternetAfterAnUpdate))
        #expect(WarningContent(title: "T", paragraphs: ["a", "b"], confirmTitle: "Y", cancelTitle: "N").paragraphs == ["a", "b"])
    }

    // MARK: Explanation before the first request (#36)

    @Test func `A run saved on a step that needs a deleted import comes back on the import step`() {
        for saved in [IOSOnboardingStep.turnOffWireGuard, .killSwitch, .connect] {
            #expect(saved.resumed(imported: false, fromWireGuard: true) == .bringTunnels)
            #expect(saved.resumed(imported: true, fromWireGuard: true) == saved)
        }
        #expect(IOSOnboardingStep.turnOffWireGuard.resumed(imported: true, fromWireGuard: false) == .bringTunnels)
        #expect(IOSOnboardingStep.bringTunnels.resumed(imported: false, fromWireGuard: false) == .bringTunnels)
    }

    @Test func `A left scan page delivers nothing, a cancelled Back takes it up again and one result ends it`() {
        var attempt = IOSScanAttempt()
        let first = attempt.comeBack()
        #expect(!first, "the first appearance resumes nothing")
        attempt.leave()
        let leftFinish = attempt.finish()
        #expect(!attempt.accepts && !leftFinish)
        let resumed = attempt.comeBack()
        #expect(resumed)
        let delivered = attempt.finish()
        #expect(delivered)
        let again = attempt.finish()
        #expect(!attempt.accepts && !again, "one result only")
        attempt.leave()
        let afterDelivery = attempt.comeBack()
        #expect(!afterDelivery, "a delivered attempt stays ended")
    }

    @Test func `Setup explains before any step that can install`() {
        #expect(IOSOnboardingStep.explainVPN.rawValue < IOSOnboardingStep.bringTunnels.rawValue)
        #expect(IOSOnboardingStep.welcome.previous == nil)
        #expect(IOSOnboardingStep.connect.next == nil)
        #expect(IOSOnboardingStep.allCases.filter(\.showsMark) == [.welcome])
    }

    @Test func `The notice is needed for a first save until read and never while restoring`() {
        #expect(IOSInstallNotice.isNeeded(profileCount: 0, restorationPending: false, acknowledged: false))
        #expect(!IOSInstallNotice.isNeeded(profileCount: 0, restorationPending: false, acknowledged: true))
        #expect(!IOSInstallNotice.isNeeded(profileCount: 1, restorationPending: false, acknowledged: false))
        #expect(!IOSInstallNotice.isNeeded(profileCount: 0, restorationPending: true, acknowledged: false))
    }

    // MARK: Pending review (#40)

    @Test func `A review is offered only when the current task has finished`() {
        func offer(
            review: Bool = true, onboarding: Bool = true, restoring: Bool = false, sheet: Bool = false, editor: Bool = false,
        ) -> Bool {
            IOSPendingReviewPlan.shouldOffer(
                hasReview: review, onboardingComplete: onboarding, restorationPending: restoring, addSheetOpen: sheet, editorOpen: editor,
            )
        }
        #expect(offer())
        #expect(!offer(review: false))
        #expect(!offer(onboarding: false))
        #expect(!offer(restoring: true))
        #expect(!offer(sheet: true))
        #expect(!offer(editor: true))
    }

    @Test func `During setup a queued review is offered on the import step alone`() {
        for step in IOSOnboardingStep.allCases {
            #expect(IOSPendingReviewPlan.shouldOfferInSetup(
                hasReview: true, step: step, addSheetOpen: false, editorOpen: false,
            ) == (step == .bringTunnels))
        }
        #expect(!IOSPendingReviewPlan.shouldOfferInSetup(hasReview: false, step: .bringTunnels, addSheetOpen: false, editorOpen: false))
        #expect(!IOSPendingReviewPlan.shouldOfferInSetup(hasReview: true, step: .bringTunnels, addSheetOpen: true, editorOpen: false))
        #expect(!IOSPendingReviewPlan.shouldOfferInSetup(hasReview: true, step: .bringTunnels, addSheetOpen: false, editorOpen: true))
    }

    // MARK: Scan states (#40)

    @Test func `Waiting, denial, no camera and an unreadable code explain themselves differently`() {
        let states: [IOSScanState] = [.failed(.cameraDenied), .failed(.cameraUnavailable), .failed(.unreadable)]
        let titles = states.compactMap { $0.explanation?.title }
        let bodies = states.compactMap { $0.explanation?.body }
        #expect(Set(titles).count == 3 && Set(bodies).count == 3)
        #expect(IOSScanState.preparing.explanation == nil && IOSScanState.preparing.isPreparing)
        #expect(IOSScanState.scanning.explanation == nil && !IOSScanState.scanning.isPreparing)
        #expect(IOSScanState.failed(.cameraDenied).offersSettings && !IOSScanState.failed(.unreadable).offersSettings)
        #expect(IOSScanState.failed(.unreadable).offersRetry && !IOSScanState.failed(.cameraDenied).offersRetry)
    }

    @Test func `A withheld camera pauses the scan and the scan goes on by itself`() {
        let paused = IOSScanState.scanning.applying(.interrupted)
        #expect(paused == .interrupted && paused.explanation?.title == PlatformStrings.scanInterruptedTitle)
        // The camera view stays, or nothing would notice that the camera is back.
        #expect(paused.keepsCamera && !IOSScanState.failed(.unreadable).keepsCamera)
        #expect(!paused.offersRetry && !paused.offersSettings)
        // A start reported late does not end the interruption; its end does.
        #expect(paused.applying(.running) == .interrupted)
        #expect(paused.applying(.resumed) == .scanning)
        #expect(IOSScanState.preparing.applying(.interrupted) == .interrupted)
        #expect(IOSScanState.delivered.applying(.interrupted) == .delivered)
    }

    @Test func `One scan opens one review`() {
        var state = IOSScanState.preparing
        state = state.applying(.running)
        #expect(state == .scanning)
        state = state.applying(.payload)
        #expect(state == .delivered)
        #expect(state.applying(.payload) == .delivered)
        #expect(state.applying(.failure(.unreadable)) == .delivered)
        #expect(IOSScanState.failed(.cameraDenied).applying(.payload) == .failed(.cameraDenied))
        #expect(IOSScanState.preparing.applying(.failure(.cameraDenied)) == .failed(.cameraDenied))
    }

    @Test func `New copy is present`() {
        let all = PlatformStrings.onboardingCatalogue + PlatformStrings.migrationCatalogue
        #expect(all.allSatisfy { !$0.isEmpty })
        #expect(Set(all).count == all.count)
    }
}
