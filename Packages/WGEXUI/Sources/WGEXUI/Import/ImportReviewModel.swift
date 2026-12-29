// SPDX-License-Identifier: MIT
import Foundation
import Observation
import WGEXCore

public struct ImportDuplicate: Identifiable, Hashable {
    public let id: UUID
    public let sameName: Bool
    public let samePublicKey: Bool
}

/// Review owns parsed key buffers until the caller accepts or dismisses it.
/// It does not store profiles or change the backend.
@MainActor @Observable
public final class ImportReviewModel: CustomStringConvertible, CustomReflectable, Identifiable {
    /// Where this review's own save stands. Only the owner that saves moves it past `idle`.
    public enum SaveState: Equatable, Sendable {
        case idle, saving, failed(String), saved
    }

    public nonisolated var id: ObjectIdentifier { ObjectIdentifier(self) }
    /// Edits of any input the evaluation reads (name, existing tunnels, the replace decision, the IPv6 choice) drop the
    /// cached results; nothing else does, so selecting and scrolling never revalidate.
    public var name: String { didSet { cached = nil } }
    public var existingProfiles: [TunnelProfile] { didSet { cached = nil } }
    /// The tunnel the user chose to replace. It is only a recorded decision: it counts (see ``replacementTarget``) while it
    /// is still the tunnel this review would replace. Its own key is not a duplicate: only keys of other tunnels count.
    public var replacingID: UUID? { didSet { cached = nil } }
    /// Whether a tunnel is running now. The owner supplies it so the review can say, before saving, that a replacement
    /// restarts the tunnel. Read live, never cached.
    @ObservationIgnored public var isRunning: (UUID) -> Bool = { _ in false }
    /// Policy saved by either import action; IPv4 full tunnels default to blocking IPv6 outside the tunnel.
    public var ipv6Policy: IPv6Policy { didSet { cached = nil } }
    /// Whether the source gets the IPv6 choice, because it carries all IPv4 traffic and not the IPv6 default.
    public let showsIPv6PolicyChoice: Bool
    /// Where a tunnel may be stored without an address or a server (the Mac), a file that lacks one is offered with a warning and
    /// finished in the editor; elsewhere it is refused. The owner sets it before the review is shown.
    public var admitsDrafts = false { didSet { cached = nil } }
    /// "Convert" was chosen: ``profile`` has the convertible hook lines replaced by native settings.
    public var convertsHooks = false { didSet { cached = nil } }
    /// Mac only: the user chose "Run anyway". The owner acts on it after the tunnel is saved, because consent is pinned to the
    /// saved text and needs administrator authentication.
    public var hookChoice = HookChoice.off
    public private(set) var actionFailed = false
    public private(set) var isConfirming = false
    public private(set) var saveState = SaveState.idle
    /// The chosen or dropped file this review came from, if any (see ``ImportSourceFile``).
    public var sourceID: UUID?
    /// How many times the full evaluation ran. A test seam: unchanged inputs must not raise it.
    @ObservationIgnored public private(set) var evaluationCount = 0
    @ObservationIgnored private var cached: Evaluation?
    @ObservationIgnored private let parsed: ReviewedConfiguration?
    @ObservationIgnored private let sourceDiagnostics: [ConfigDiagnostic]
    /// What Convert makes of the file, worked out once: the file does not change, and a view reads it many times.
    @ObservationIgnored private lazy var conversion = parsed?.value.profile.convertingHooks()

    public init(parsed: consuming ParsedConfiguration, existingProfiles: [TunnelProfile] = []) {
        name = parsed.profile.name; self.existingProfiles = existingProfiles
        // The parser already chose to block IPv6 for an IPv4-only full tunnel; the picker stays for another choice.
        showsIPv6PolicyChoice = parsed.profile.validate().contains { $0.code == .ipv6BlockedIPv4Only }
        ipv6Policy = parsed.profile.protection.ipv6Policy
        sourceDiagnostics = parsed.diagnostics; self.parsed = ReviewedConfiguration(consume parsed)
    }

    /// Parser failures have no profile or keys. They remain reviewable but cannot be confirmed.
    public init(parseError: ConfigParseError, name: String = "", existingProfiles: [TunnelProfile] = []) {
        self.name = name; self.existingProfiles = existingProfiles; parsed = nil
        ipv6Policy = .tunnel; showsIPv6PolicyChoice = false
        switch parseError {
        case let .diagnostics(issues): sourceDiagnostics = issues
        case .invalidUTF8:
            sourceDiagnostics = [ConfigDiagnostic(severity: .error, code: .unknownKey, message: EditorStrings.invalidUTF8)]
        }
    }

    /// Source adapters may erase the parser's typed error. Unknown errors are never displayed verbatim.
    public convenience init(parseError: any Error, name: String = "", existingProfiles: [TunnelProfile] = []) {
        let error = (parseError as? ConfigParseError) ?? .diagnostics([
            ConfigDiagnostic(severity: .error, code: .unknownKey, message: EditorStrings.importFailed),
        ])
        self.init(parseError: error, name: name, existingProfiles: existingProfiles)
    }

    public var description: String {
        "ImportReviewModel(<redacted>)"
    }

    public var customMirror: Mirror {
        Mirror(self, children: EmptyCollection<Mirror.Child>())
    }

    public var profile: TunnelProfile {
        var profile = (convertsHooks ? conversion?.profile : parsed?.value.profile) ?? TunnelProfile(name: name)
        profile.name = name; profile.protection.ipv6Policy = ipv6Policy
        return profile
    }

    /// Whether Convert replaced or removed any line; false when every line it looked at stayed.
    public var didConvertHooks: Bool {
        convertsHooks && (conversion?.converted ?? 0) > 0
    }

    /// Why Convert left a line that adds a route.
    private var hookNotes: [ConfigDiagnostic] {
        convertsHooks ? conversion?.notes ?? [] : []
    }

    /// The hook lines that remain after the user's choices, shown verbatim in the review.
    public var hooks: [HookLine] {
        profile.hooks
    }

    /// "Convert": the convertible hook lines become native settings when the tunnel is added.
    public func convertHooks() {
        convertsHooks = true
    }

    private struct Evaluation {
        var candidate: UUID?
        var target: UUID?
        var replacementRefusedUnfinished: Bool
        var duplicates: [ImportDuplicate]
        var diagnostics: [ConfigDiagnostic]
        var sourceErrors: [ConfigDiagnostic]
        var nameHasError: Bool
    }

    /// One pass over the inputs, reused until one of them changes. Reading the inputs here (even on a hit) keeps the
    /// observation of a view that only reads cached results correct.
    private var evaluation: Evaluation {
        _ = name
        let existing = existingProfiles
        let replacing = replacingID
        _ = ipv6Policy
        _ = convertsHooks
        if let cached { return cached }
        evaluationCount += 1
        guard parsed != nil else {
            let result = Evaluation(
                candidate: nil, target: nil, replacementRefusedUnfinished: false, duplicates: [],
                diagnostics: sourceDiagnostics,
                sourceErrors: sourceDiagnostics.filter { $0.severity == .error }, nameHasError: false,
            )
            cached = result; return result
        }
        let shared = ImportRules.evaluate(
            profile: profile, name: name, sourceDiagnostics: sourceDiagnostics + hookNotes, existing: existing,
            replacing: replacing, admitsDrafts: admitsDrafts,
        )
        let result = Evaluation(
            candidate: shared.candidate, target: shared.target,
            replacementRefusedUnfinished: shared.replacementRefusedUnfinished,
            duplicates: shared.duplicates.map { ImportDuplicate(id: $0.id, sameName: $0.sameName, samePublicKey: $0.samePublicKey) },
            diagnostics: shared.diagnostics, sourceErrors: shared.sourceErrors, nameHasError: shared.nameHasError,
        )
        cached = result
        return result
    }

    public var duplicates: [ImportDuplicate] {
        evaluation.duplicates
    }

    /// The tunnel Replace would overwrite: the first existing tunnel with the same name or key, whether or not it is
    /// already marked as replaced, so the choice stays on screen after it clears the key refusal.
    public var replacementCandidate: UUID? {
        evaluation.candidate
    }

    /// Public peer identities whose saved PSKs will be removed or replaced by this import.
    public var replacementPSKChanges: (removed: [PublicKey], supplied: [PublicKey]) {
        guard parsed != nil, let target = replacementTarget, let previous = existingProfiles.first(where: { $0.id == target }) else {
            return ([], [])
        }
        let supplied = profile.peers.filter(\.hasPresharedKey).map(\.publicKey)
        let suppliedSet = Set(supplied)
        let removed = previous.peers.filter { $0.hasPresharedKey && !suppliedSet.contains($0.publicKey) }.map(\.publicKey)
        return (removed, supplied)
    }

    /// The tunnel Replace will overwrite, or nil. The decision belongs to the candidate it was made for: renaming the
    /// incoming tunnel, editing it, or losing the tunnel from the list so another one (or none) matches ends the
    /// decision, and Replace must be chosen again.
    public var replacementTarget: UUID? {
        replacementRefusedUnfinished ? nil : evaluation.target
    }

    /// The file is unfinished and the tunnel it matches is complete or running: Replace is not offered, only Add as a new
    /// tunnel ("Finish it in the editor first"). A tunnel that is running is always complete; both are checked.
    public var replacementRefusedUnfinished: Bool {
        evaluation.replacementRefusedUnfinished || needsFinishing && (replacementCandidate.map(isRunning) ?? false)
    }

    public var isReplacing: Bool {
        replacementTarget != nil
    }

    /// Name of the saved tunnel Replace would overwrite, as the user knows it.
    public var replacementName: String? {
        replacementTarget.flatMap { id in existingProfiles.first { $0.id == id }?.name }
    }

    /// True when replacing now would restart a running tunnel.
    public var replacementRestartsTunnel: Bool {
        replacementTarget.map(isRunning) ?? false
    }

    /// Marks the candidate as the tunnel being replaced (or clears it), so its own key is not a duplicate.
    public func setReplacing(_ replacing: Bool) {
        replacingID = replacing ? replacementCandidate : nil
    }

    /// The saved tunnels changed while this review was open. Everything the person entered stays, except a decision to replace
    /// when it no longer overwrites the tunnel it was made for (another one, none, or one with a new name or key): that one is
    /// asked again, also when the old tunnel comes back later. The same holds while an edited name sets the decision aside.
    public func refreshExisting(_ profiles: [TunnelProfile]) {
        guard replacingID != nil else { existingProfiles = profiles; return }
        let before = replacedIdentity
        existingProfiles = profiles
        if replacedIdentity != before { replacingID = nil }
    }

    private struct ReplacedIdentity: Equatable {
        var name: String
        var key: PublicKey
        var isTarget: Bool
    }

    private var replacedIdentity: ReplacedIdentity? {
        guard let saved = existingProfiles.first(where: { $0.id == replacingID }) else { return nil }
        return ReplacedIdentity(name: saved.name, key: saved.interface.publicKey, isTarget: evaluation.target == saved.id)
    }

    public var keyInUseElsewhere: Bool {
        duplicates.contains(where: \.samePublicKey)
    }

    /// The parser removed a hook line because it held key material. The source still holds that text.
    public var removedKeyMaterialHook: Bool {
        sourceDiagnostics.contains { $0.code == .ignoredHook && $0.hookOutcome == .removedKeyMaterial }
    }

    public var diagnostics: [ConfigDiagnostic] {
        evaluation.diagnostics
    }

    /// Errors that remain when the editable name is replaced with a valid one.
    public var sourceErrors: [ConfigDiagnostic] {
        evaluation.sourceErrors
    }

    /// Whether changing the editable name can remove a current validation error.
    public var nameHasError: Bool {
        evaluation.nameHasError
    }

    public var errors: [ConfigDiagnostic] {
        diagnostics.filter { $0.severity == .error }
    }

    public var warnings: [ConfigDiagnostic] {
        diagnostics.filter { $0.severity == .warning }
    }

    /// The tunnel will be added but cannot run yet (no address, no server, or no AllowedIPs range on any server: the one rule
    /// `TunnelProfile.isComplete`): it is never connected from the review, and the editor finishes it.
    public var needsFinishing: Bool {
        parsed != nil && !profile.isComplete
    }

    public var canImport: Bool {
        parsed != nil && errors.isEmpty && !isConfirming && saveState != .saving
    }

    /// The owner that saves reports progress here. A saving review cannot be submitted again.
    public func markSaving() { saveState = .saving; actionFailed = false }
    public func markSaved() { saveState = .saved; actionFailed = false }
    public func markFailed(_ reason: String) { saveState = .failed(reason); actionFailed = true }

    /// Borrowed bytes are valid only during this callback. Owners must explicitly copy into their transaction.
    @discardableResult
    public func confirm(using action: (TunnelProfile, borrowing ParsedSecrets) throws -> Void) -> Bool {
        guard canImport, let parsed else { return false }
        isConfirming = true
        defer { isConfirming = false }
        do { try action(profile, parsed.value.secrets); actionFailed = false; return true }
        catch { markFailed(MacStrings.importCouldNotBeCompletedTry); return false }
    }
}

/// A reference wrapper permits an optional uniquely owned parse result without copying its keys.
private final class ReviewedConfiguration {
    let value: ParsedConfiguration
    init(_ value: consuming ParsedConfiguration) {
        self.value = value
    }
}
