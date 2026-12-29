// SPDX-License-Identifier: MIT

/// Why a scan produced no payload. The owner shows fixed copy for each; the camera never reports the code itself.
public nonisolated enum IOSScanFailure: Sendable, Equatable {
    case cameraDenied, cameraUnavailable, unreadable
}

/// One visit to the scan page as far as delivering goes, apart from the camera, so it can be tested without one.
public nonisolated struct IOSScanAttempt: Sendable, Equatable {
    /// The scan page is leaving or gone; a Back gesture can still be given up.
    public private(set) var away = false
    /// A code or a failure was delivered: the attempt is over for good.
    public private(set) var finished = false

    public init() {}

    /// Whether a camera callback may still act.
    public var accepts: Bool { !away && !finished }

    public mutating func leave() { away = true }

    /// True when the page comes back to an unfinished attempt, which the camera then has to take up again.
    public mutating func comeBack() -> Bool {
        let resumes = away && !finished
        away = false
        return resumes
    }

    /// Ends the attempt for one delivery; false when nothing may be delivered now.
    public mutating func finish() -> Bool {
        guard accepts else { return false }
        finished = true
        return true
    }
}

/// What the scan page shows. Waiting, a failure and a delivered code are different states; once a code is delivered
/// or a failure is shown, later camera events change nothing, so one scan opens one review.
public nonisolated enum IOSScanState: Sendable, Equatable {
    /// `interrupted`: the system withholds the camera (another app uses it, or WGEX is beside another app) and gives it back.
    case preparing, scanning, interrupted, failed(IOSScanFailure), delivered

    /// A camera event.
    public enum Event: Sendable, Equatable {
        case running, payload, failure(IOSScanFailure), interrupted, resumed
    }

    /// The state after `event`.
    public func applying(_ event: Event) -> IOSScanState {
        switch (self, event) {
        case (.delivered, _), (.failed, _): self
        case (_, .payload): .delivered
        case let (_, .failure(failure)): .failed(failure)
        case (_, .interrupted): .interrupted
        // Only the end of the interruption ends it: a start that was reported late does not.
        case (.interrupted, .running): self
        case (_, .running), (_, .resumed): .scanning
        }
    }

    /// Whether to wait over the camera area.
    public var isPreparing: Bool { self == .preparing }

    /// The camera view stays in place: a failure ends it, an interruption only covers it, since scanning then goes on by itself.
    public var keepsCamera: Bool {
        if case .failed = self { false } else { true }
    }

    /// Title and explanation for a failure or an interruption; nil while waiting or scanning.
    public var explanation: (title: String, body: String)? {
        if self == .interrupted { return (PlatformStrings.scanInterruptedTitle, PlatformStrings.scanInterruptedBody) }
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

    /// During first-run setup the import step takes the queued review itself, so a file shared to WGEX there counts as part
    /// of the set-up. On every other step it waits for the import step, or for the shell after setup.
    public static func shouldOfferInSetup(
        hasReview: Bool, step: IOSOnboardingStep, addSheetOpen: Bool, editorOpen: Bool,
    ) -> Bool {
        hasReview && step == .bringTunnels && !addSheetOpen && !editorOpen
    }
}

/// The first-run steps in order. The migration steps (`bringTunnels`, `turnOffWireGuard`, `killSwitch`) belong to the guided
/// migration off the official WireGuard app; `sequence(imported:fromWireGuard:)` is what a run actually shows.
public nonisolated enum IOSOnboardingStep: Int, CaseIterable, Sendable {
    case welcome, explainVPN, bringTunnels, turnOffWireGuard, killSwitch, connect

    /// The step before it in the full order, if any.
    public var previous: IOSOnboardingStep? { Self(rawValue: rawValue - 1) }
    /// The step after it in the full order, if any.
    public var next: IOSOnboardingStep? { Self(rawValue: rawValue + 1) }
    /// One-based position in the full order.
    public var position: Int { rawValue + 1 }
    /// The brand mark shows once, on the first step; later steps give the decision the room.
    public var showsMark: Bool { self == .welcome }
    /// The steps that carry Finish Later, and Stop Migration once the tunnels are known to come from the WireGuard app.
    public var isMigrationStep: Bool { self == .bringTunnels || self == .turnOffWireGuard || self == .killSwitch }

    /// The stable name saved with the run's progress; the raw value may move when a step is added.
    public var name: String { String(describing: self) }

    /// A run saved on one of the two closing steps of an earlier version comes back on the step that replaced them.
    public init?(name: String) {
        let current = ["onDemand", "forceAllTraffic"].contains(name) ? Self.connect.name : name
        guard let step = Self.allCases.first(where: { $0.name == current }) else { return nil }
        self = step
    }

    /// The steps a run shows. The kill switch and the first connection need a tunnel that was brought in; turning WireGuard
    /// off concerns only a person whose tunnels come from the WireGuard app on this device.
    public static func sequence(imported: Bool, fromWireGuard: Bool) -> [IOSOnboardingStep] {
        allCases.filter { step in
            switch step {
            case .welcome, .explainVPN, .bringTunnels: true
            case .turnOffWireGuard: imported && fromWireGuard
            case .killSwitch, .connect: imported
            }
        }
    }

    /// Where a run saved on this step comes back: here while the run still shows it, else on the import step, when the
    /// tunnels the later steps were about are gone.
    public func resumed(imported: Bool, fromWireGuard: Bool) -> IOSOnboardingStep {
        Self.sequence(imported: imported, fromWireGuard: fromWireGuard).contains(self) ? self : .bringTunnels
    }

    /// The step after this one in `sequence(imported:fromWireGuard:)`; nil after the last.
    public func following(imported: Bool, fromWireGuard: Bool) -> IOSOnboardingStep? {
        Self.sequence(imported: imported, fromWireGuard: fromWireGuard).first { $0.rawValue > rawValue }
    }

    /// The step before this one in `sequence(imported:fromWireGuard:)`; nil before the first.
    public func preceding(imported: Bool, fromWireGuard: Bool) -> IOSOnboardingStep? {
        Self.sequence(imported: imported, fromWireGuard: fromWireGuard).last { $0.rawValue < rawValue }
    }

    /// One-based place in `sequence(imported:fromWireGuard:)` for the step label.
    public func position(imported: Bool, fromWireGuard: Bool) -> Int {
        Self.sequence(imported: imported, fromWireGuard: fromWireGuard).filter { $0.rawValue <= rawValue }.count
    }
}
