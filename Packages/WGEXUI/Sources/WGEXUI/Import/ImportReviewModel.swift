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
    /// Whether the source needs an explicit IPv6 policy because its interface is IPv4-only with full IPv4 routes.
    public let showsIPv6PolicyChoice: Bool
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

    public init(parsed: consuming ParsedConfiguration, existingProfiles: [TunnelProfile] = []) {
        name = parsed.profile.name; self.existingProfiles = existingProfiles
        showsIPv6PolicyChoice = parsed.profile.validate().contains { $0.code == .ipv6PolicyRequired }
        ipv6Policy = showsIPv6PolicyChoice ? .blockOutside : parsed.profile.protection.ipv6Policy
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
        var profile = parsed?.value.profile ?? TunnelProfile(name: name)
        profile.name = name; profile.protection.ipv6Policy = ipv6Policy
        if convertsHooks { profile = profile.convertingHooks().profile }
        return profile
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
        var duplicates: [ImportDuplicate]
        var diagnostics: [ConfigDiagnostic]
        var sourceErrors: [ConfigDiagnostic]
        var nameHasError: Bool
    }

    /// One pass over the inputs, reused until one of them changes. Reading the inputs here (even on a hit) keeps the
    /// observation of a view that only reads cached results correct.
    private var evaluation: Evaluation {
        let wanted = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let existing = existingProfiles
        let replacing = replacingID
        _ = ipv6Policy
        if let cached { return cached }
        evaluationCount += 1
        guard parsed != nil else {
            let result = Evaluation(
                candidate: nil, target: nil, duplicates: [], diagnostics: sourceDiagnostics,
                sourceErrors: sourceDiagnostics.filter { $0.severity == .error }, nameHasError: false,
            )
            cached = result; return result
        }
        let current = profile
        let key = current.interface.publicKey
        let candidate = existing.first {
            $0.name.trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare(wanted) == .orderedSame
                || $0.interface.publicKey == key
        }?.id
        let target = replacing != nil && replacing == candidate ? replacing : nil
        let duplicates = existing.compactMap { other -> ImportDuplicate? in
            let sameName = other.name.trimmingCharacters(in: .whitespacesAndNewlines)
                .caseInsensitiveCompare(wanted) == .orderedSame
            let sameKey = other.id != target && other.interface.publicKey == key
            return sameName || sameKey ? ImportDuplicate(id: other.id, sameName: sameName, samePublicKey: sameKey) : nil
        }
        // Revalidate edited fields. Only the original IPv6-policy diagnostic is replaced by current validation.
        let inUse = Set(existing.filter { $0.id != target }.map(\.interface.publicKey))
        let carried = sourceDiagnostics.filter { $0.code != .ipv6PolicyRequired }
        var seen = Set<ConfigDiagnostic>()
        let diagnostics = (carried + current.validate(publicKeysInUse: inUse)).filter { seen.insert($0).inserted }
        // Errors that remain when the editable name is replaced with a valid one.
        var renamed = current
        renamed.name = "Review"
        let sourceErrors = (carried + renamed.validate(publicKeysInUse: inUse)).filter { $0.severity == .error }
        let baseline = Set(TunnelProfile(name: "Review").validate())
        let nameHasError = TunnelProfile(name: name).validate().contains { $0.severity == .error && !baseline.contains($0) }
        let result = Evaluation(
            candidate: candidate, target: target, duplicates: duplicates, diagnostics: diagnostics,
            sourceErrors: sourceErrors, nameHasError: nameHasError,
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
        evaluation.target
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
