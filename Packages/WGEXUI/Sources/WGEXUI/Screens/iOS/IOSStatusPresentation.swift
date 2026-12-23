// SPDX-License-Identifier: MIT

// No iOS guard: host unit tests compile this presentation mapping.
import Foundation
import WGEXCore

/// Where the status report stands on iPhone and iPad (#31), from the status loop's own lifecycle: nothing received yet,
/// the latest result, or a stream that ended without a new result.
public nonisolated enum IOSReportState: Equatable, Sendable {
    /// No report has arrived since launch; no connection is settled.
    case waiting
    /// The latest report is the last result of a running stream.
    case current
    /// The stream ended without a new result; `lastReport` is when the last one arrived. The earlier confirmation is withdrawn.
    case interrupted(lastReport: Date?)
}

/// One application-level line for a condition no single tunnel owns (#31): shown once, never repeated on every profile.
public nonisolated struct IOSStatusNotice: Equatable, Sendable {
    public enum Kind: Equatable, Sendable {
        case waiting, interrupted, unattributedFailure
    }

    public let kind: Kind
    public let title: String
    public let detail: String
    /// The next step, when there is one.
    public let action: ProtectionAction?
}

/// iOS presentation values compiled on the host as well as the simulator.
/// Protection claims, chips and colours remain owned by the shared presenter.
public nonisolated struct IOSStatusPresentation: Sendable {
    public let protection: ProtectionPresentation

    public init(
        status: TunnelStatus,
        userInitiated: Bool,
        now: Date = Date(),
        staleness: Staleness = .fresh,
        report: IOSReportState = .current,
    ) {
        let context = ProtectionContext(
            platform: .iOS, now: now, staleness: staleness,
            userInitiated: userInitiated, unknownReason: .extensionUnavailable,
        )
        protection = switch report {
        case .current: ProtectionPresentation(status: status, context: context)
        case .waiting: Self.waiting()
        case let .interrupted(lastReport): Self.interrupted(lastReport: lastReport, now: now)
        }
    }

    /// Before the first report: no protection claim, no colour, no settled connection.
    private static func waiting() -> ProtectionPresentation {
        ProtectionPresentation(
            verdict: .unknown, glyph: ProtectionVerdict.unknown.glyph, ring: .indeterminate, colour: .unknown,
            primary: PhaseStrings.checkingStatus, secondary: PhaseStrings.waitingForFirstReport, action: .checkAgain,
        )
    }

    /// After a stream that ended without a new result: the earlier confirmation is withdrawn and the next step offered.
    private static func interrupted(lastReport: Date?, now: Date) -> ProtectionPresentation {
        let last = lastReport.map { PhaseStrings.lastReport(UIFormat.ago($0, now: now)) } ?? ""
        return ProtectionPresentation(
            verdict: .stale, glyph: ProtectionVerdict.stale.glyph, ring: .none, colour: .unknown,
            primary: PhaseStrings.statusUpdatesStopped,
            secondary: ProtectionPresentation.joinSentences([
                PhaseStrings.confirmationWithdrawn,
                last,
                PhaseStrings.nextStepAfterInterruption,
            ]),
            action: .checkAgain, isStale: true,
        )
    }

    /// The condition no tunnel owns, once for the whole app (#31). A failed report that names no saved profile gives
    /// a notice and leaves every saved profile as it was; a report that names one (a fresh report) gives none, as the
    /// page of that profile shows it. `knownProfileIDs` are the saved profiles; an owner outside them is unattributed too.
    public static func notice(
        status: TunnelStatus, report: IOSReportState, activeProfileID: UUID?, knownProfileIDs: Set<UUID>,
        userInitiated: Bool = false, now: Date = Date(),
    ) -> IOSStatusNotice? {
        switch report {
        case .waiting:
            return IOSStatusNotice(
                kind: .waiting, title: PhaseStrings.checkingStatus, detail: PhaseStrings.waitingForFirstReport, action: nil,
            )
        case let .interrupted(lastReport):
            let presentation = interrupted(lastReport: lastReport, now: now)
            return IOSStatusNotice(kind: .interrupted, title: presentation.primary, detail: presentation.secondary, action: .checkAgain)
        case .current:
            guard case .failed = status.phase else { return nil }
            if let owner = status.activeProfileID ?? activeProfileID, knownProfileIDs.contains(owner) {
                return nil
            }
            let presentation = IOSStatusPresentation(status: status, userInitiated: userInitiated, now: now).protection
            // Reconnecting nobody in particular is no next step.
            let action: ProtectionAction = presentation.action == .reconnect ? .checkAgain : presentation.action
            return IOSStatusNotice(
                kind: .unattributedFailure,
                title: PhaseStrings.unattributedFailureTitle,
                detail: ProtectionPresentation.joinSentences([PhaseStrings.reportNamesNoTunnel, presentation.secondary]),
                action: action,
            )
        }
    }
}
