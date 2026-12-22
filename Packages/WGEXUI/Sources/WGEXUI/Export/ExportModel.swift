// SPDX-License-Identifier: MIT
import Foundation
import Observation
import WGEXCore

/// Explicit confirmation is required for each file or QR containing keys.
@MainActor @Observable
public final class ExportModel: CustomStringConvertible, CustomReflectable {
    public enum Purpose: Sendable { case file, qr }
    public let profile: TunnelProfile
    public private(set) var pendingPurpose: Purpose?
    @ObservationIgnored private var confirmedPurpose: Purpose?
    @ObservationIgnored private let backing: ParsedConfiguration
    /// Decided from the stored document alone, so the sheet can say what the file will lack before any key is read.
    @ObservationIgnored private let plan: WgQuickExportPlan

    /// What the saved file will carry of the imported one (see `planWgQuickExport`).
    public var fidelity: ExportFidelity {
        plan.fidelity
    }

    /// Shown on the sheet when the file cannot keep the imported file's own lines; nil otherwise.
    public var originalLinesNotice: String? {
        plan.fidelity.omitsOriginalLines ? ExportCopy.originalLinesOmitted : nil
    }

    /// Shown when the file keeps lines of the imported file that the tunnel does not use (`Table`, `FwMark`, `SaveConfig`...); nil
    /// when it keeps none.
    public var unusedLinesNotice: String? {
        plan.unusedLineCount > 0 ? ExportCopy.unusedLinesKept(plan.unusedLineCount) : nil
    }

    /// The stored profile's own original text is used, with edits applied in place; nothing else is supplied.
    public init(profile: TunnelProfile, secrets: consuming ParsedSecrets) {
        self.profile = profile
        plan = planWgQuickExport(profile)
        backing = ParsedConfiguration(
            profile: profile,
            diagnostics: [],
            secrets: consume secrets,
            original: profile.original ?? OriginalText(text: "", sha256OfOriginal: Data()),
        )
    }

    public init(parsed: consuming ParsedConfiguration) {
        profile = parsed.profile; plan = planWgQuickExport(parsed.profile); backing = parsed
    }

    public var description: String {
        "ExportModel(<redacted>)"
    }

    public var customMirror: Mirror {
        Mirror(self, children: EmptyCollection<Mirror.Child>())
    }

    public var shareableText: String {
        serialiseWgQuick(profile)
    }

    public var suggestedFilename: String {
        "WireGuard.conf"
    }

    public func request(_ purpose: Purpose) {
        confirmedPurpose = nil; pendingPurpose = purpose
    }

    public func cancel() {
        pendingPurpose = nil; confirmedPurpose = nil
    }

    public func confirm() {
        confirmedPurpose = pendingPurpose; pendingPurpose = nil
    }

    /// A one-use grant; no secret String or system-share representation is available.
    public func confirmedFileText() throws -> SecretText {
        guard confirmedPurpose == .file else { throw ExportError.confirmationRequired }
        confirmedPurpose = nil
        return try restoreWgQuickPlan(plan, secrets: backing.secrets)
    }

    /// Normalised wg-quick bytes for the QR renderer, including the keys.
    public func confirmedQRPayload() throws -> SecretText {
        guard confirmedPurpose == .qr else { throw ExportError.confirmationRequired }
        confirmedPurpose = nil
        return try serialiseWgQuick(profile, secrets: backing.secrets)
    }
}

public nonisolated enum ExportError: Error, Sendable {
    case confirmationRequired, fileWriteFailed, unsupportedPlatform
}
