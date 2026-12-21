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

/// The first-run steps in order. The migration steps (`bringTunnels`, `turnOffWireGuard`, `killSwitch`) belong to the guided
/// migration off the official WireGuard app; `sequence(imported:)` is what a run actually shows.
public nonisolated enum IOSOnboardingStep: Int, CaseIterable, Sendable {
    case welcome, explainVPN, bringTunnels, turnOffWireGuard, killSwitch, onDemand, forceAllTraffic

    /// The step before it in the full order, if any.
    public var previous: IOSOnboardingStep? { Self(rawValue: rawValue - 1) }
    /// The step after it in the full order, if any.
    public var next: IOSOnboardingStep? { Self(rawValue: rawValue + 1) }
    /// One-based position in the full order.
    public var position: Int { rawValue + 1 }
    /// Steps that import or save must come after the explanation.
    public var canRequestInstall: Bool { self == .bringTunnels }
    /// The brand mark shows once, on the first step; later steps give the decision the room.
    public var showsMark: Bool { self == .welcome }
    /// The steps of the migration, which carry Finish Later and Stop Migration.
    public var isMigrationStep: Bool { self == .bringTunnels || self == .turnOffWireGuard || self == .killSwitch }

    /// The stable name saved with the run's progress; the raw value may move when a step is added.
    public var name: String { String(describing: self) }

    public init?(name: String) {
        guard let step = Self.allCases.first(where: { $0.name == name }) else { return nil }
        self = step
    }

    /// The steps a run shows. Turning the other VPN off and the kill switch only make sense once a tunnel was brought in.
    public static func sequence(imported: Bool) -> [IOSOnboardingStep] {
        allCases.filter { imported || ($0 != .turnOffWireGuard && $0 != .killSwitch) }
    }

    /// The step after this one in `sequence(imported:)`; nil after the last.
    public func following(imported: Bool) -> IOSOnboardingStep? {
        Self.sequence(imported: imported).first { $0.rawValue > rawValue }
    }

    /// The step before this one in `sequence(imported:)`; nil before the first.
    public func preceding(imported: Bool) -> IOSOnboardingStep? {
        Self.sequence(imported: imported).last { $0.rawValue < rawValue }
    }

    /// One-based place in `sequence(imported:)` for the step label.
    public func position(imported: Bool) -> Int {
        Self.sequence(imported: imported).filter { $0.rawValue <= rawValue }.count
    }

    /// The order is valid when the explanation precedes every step that can request installation.
    public static var explainsBeforeInstall: Bool {
        guard let explain = allCases.firstIndex(of: .explainVPN) else { return false }
        return allCases.enumerated().allSatisfy { index, step in !step.canRequestInstall || index > explain }
    }
}
