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
    /// Whether the person has confirmed and keys were handed out (to a file or a QR code) at any time. A closed sheet that
    /// never did exported nothing.
    public private(set) var keysWereReleased = false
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

    /// Whether the tunnel can run (`TunnelProfile.isComplete`). One that cannot is exported as a draft and has no QR code.
    public var isFinished: Bool {
        profile.isComplete
    }

    /// Shown when the file keeps lines of the imported file that the tunnel does not use (`Table`, `FwMark`, `SaveConfig`...); nil
    /// when it keeps none.
    public var unusedLinesNotice: String? {
        plan.unusedLineCount > 0 ? ExportCopy.unusedLinesKept(plan.unusedLineCount) : nil
    }

    /// What an export of these stored tunnels says about the imported files, the same strings the sheet shows, decided from the
    /// documents alone (no key is read), so a page can show them before anything is saved or shared. For several tunnels the
    /// unused lines are counted together.
    public static func notices(for profiles: [TunnelProfile]) -> [String] {
        let plans = profiles.map(planWgQuickExport)
        var notices: [String] = []
        if profiles.contains(where: { !$0.isComplete }) { notices.append(ExportCopy.unfinished) }
        if plans.contains(where: \.fidelity.omitsOriginalLines) { notices.append(ExportCopy.originalLinesOmitted) }
        let unused = plans.reduce(0) { $0 + $1.unusedLineCount }
        if unused > 0 { notices.append(ExportCopy.unusedLinesKept(unused)) }
        return notices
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

    /// The name a single-tunnel file starts with; also the page's value before the model exists.
    public nonisolated static let defaultFilename = "WireGuard.conf"

    public var suggestedFilename: String {
        Self.filename(forTunnelNamed: profile.name)
    }

    /// `<name>.conf`, as the official app names its files, so a saved file says which tunnel it holds. Path separators
    /// and characters that could hide or reorder the name (control, format, line and paragraph separators) become `_`.
    /// A name with nothing usable, a leading dot or an over-long name gets the fixed fallback.
    public nonisolated static func filename(forTunnelNamed name: String) -> String {
        let clean = String(name.unicodeScalars.map { scalar -> Character in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: "_"
            default: scalar == "/" || scalar == "\\" || scalar == ":" ? "_" : Character(scalar)
            }
        }).trimmingCharacters(in: .whitespaces)
        guard !clean.hasPrefix("."), clean.utf8.count <= 200, clean.contains(where: { $0 != "_" }) else { return defaultFilename }
        return clean + ".conf"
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
        confirmedPurpose = nil; keysWereReleased = true
        return try restoreWgQuickPlan(plan, secrets: backing.secrets)
    }

    /// Normalised wg-quick bytes for the QR renderer, including the keys.
    public func confirmedQRPayload() throws -> SecretText {
        guard confirmedPurpose == .qr else { throw ExportError.confirmationRequired }
        guard isFinished else { throw ExportError.unfinishedTunnel }
        confirmedPurpose = nil; keysWereReleased = true
        return try serialiseWgQuick(profile, secrets: backing.secrets)
    }
}

public nonisolated enum ExportError: Error, Sendable {
    case confirmationRequired, fileWriteFailed, unsupportedPlatform, unfinishedTunnel
}
