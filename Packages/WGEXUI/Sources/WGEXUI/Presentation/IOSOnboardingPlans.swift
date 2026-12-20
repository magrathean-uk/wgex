// SPDX-License-Identifier: MIT

/// Why a scan produced no payload. The owner shows fixed copy for each; the camera never reports the code itself.
public nonisolated enum IOSScanFailure: Sendable, Equatable {
    case cameraDenied, cameraUnavailable, unreadable
}

/// What the scan page shows. Waiting, a failure and a delivered code are different states; once a code is delivered
/// or a failure is shown, later camera events change nothing, so one scan opens one review.
public nonisolated enum IOSScanState: Sendable, Equatable {
    case preparing, scanning, failed(IOSScanFailure), delivered

    /// A camera event.
    public enum Event: Sendable, Equatable {
        case running, payload, failure(IOSScanFailure)
    }

    /// The state after `event`.
    public func applying(_ event: Event) -> IOSScanState {
        switch (self, event) {
        case (.delivered, _), (.failed, _): self
        case (_, .payload): .delivered
        case let (_, .failure(failure)): .failed(failure)
        case (.preparing, .running): .scanning
        case (.scanning, .running): self
        }
    }

    /// Whether to wait over the camera area.
    public var isPreparing: Bool { self == .preparing }

    /// Title and explanation for a failure; nil while waiting or scanning.
    public var explanation: (title: String, body: String)? {
        guard case let .failed(failure) = self else { return nil }
        switch failure {
        case .cameraDenied: return (PlatformStrings.scanDeniedTitle, PlatformStrings.scanDeniedBody)
        case .cameraUnavailable: return (PlatformStrings.scanUnavailableTitle, PlatformStrings.scanUnavailableBody)
        case .unreadable: return (PlatformStrings.scanUnreadableTitle, PlatformStrings.scanUnreadableBody)
        }
    }

    /// Only a denial is fixed in Settings; only an unreadable code is worth trying again.
    public var offersSettings: Bool { self == .failed(.cameraDenied) }
    public var offersRetry: Bool { self == .failed(.unreadable) }
}

/// Whether the explanation of iOS's VPN request must come before the next operation that can cause it.
public nonisolated enum IOSInstallNotice {
    /// Needed until a first tunnel exists and the reader has seen the explanation in this sheet. Nothing is decided while
    /// stored tunnels are still being restored: a returning user is not asked to repeat setup.
    public static func isNeeded(profileCount: Int, restorationPending: Bool, acknowledged: Bool) -> Bool {
        !restorationPending && profileCount == 0 && !acknowledged
    }
}

/// When a review queued by Open In, the share sheet or Files is offered.
public nonisolated enum IOSPendingReviewPlan {
    /// Offer it once the reader's current task has finished: onboarding complete, no add sheet, no editor, restoration done.
    /// The shell asks again whenever any of these changes, so a file that arrived mid-task is offered afterwards.
    public static func shouldOffer(
        hasReview: Bool, onboardingComplete: Bool, restorationPending: Bool, addSheetOpen: Bool, editorOpen: Bool,
    ) -> Bool {
        hasReview && onboardingComplete && !restorationPending && !addSheetOpen && !editorOpen
    }
}

/// The first-run steps in order. A later flow (guided migration) adds a case and its copy; nothing else counts steps.
public nonisolated enum IOSOnboardingStep: Int, CaseIterable, Sendable {
    case welcome, explainVPN, addTunnel, onDemand, forceAllTraffic

    /// The step before it, if any.
    public var previous: IOSOnboardingStep? { Self(rawValue: rawValue - 1) }
    /// The step after it, if any.
    public var next: IOSOnboardingStep? { Self(rawValue: rawValue + 1) }
    /// One-based position for the step label.
    public var position: Int { rawValue + 1 }
    /// Steps that import or save must come after the explanation.
    public var canRequestInstall: Bool { self == .addTunnel }
    /// The brand mark shows once, on the first step; later steps give the decision the room.
    public var showsMark: Bool { self == .welcome }

    /// The order is valid when the explanation precedes every step that can request installation.
    public static var explainsBeforeInstall: Bool {
        guard let explain = allCases.firstIndex(of: .explainVPN) else { return false }
        return allCases.enumerated().allSatisfy { index, step in !step.canRequestInstall || index > explain }
    }
}
