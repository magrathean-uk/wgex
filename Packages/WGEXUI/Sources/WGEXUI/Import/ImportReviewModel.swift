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
public final class ImportReviewModel: CustomStringConvertible, CustomReflectable {
    public var name: String
    public var existingProfiles: [TunnelProfile]
    /// The tunnel the user chose to replace. It is only a recorded decision: it counts (see ``replacementTarget``) while it
    /// is still the tunnel this review would replace. Its own key is not a duplicate: only keys of other tunnels count.
    public var replacingID: UUID?
    /// Whether a tunnel is running now. The owner supplies it so the review can say, before saving, that a replacement
    /// restarts the tunnel. Read live, never cached.
    @ObservationIgnored public var isRunning: (UUID) -> Bool = { _ in false }
    /// Policy saved by either import action; IPv4 full tunnels default to blocking IPv6 outside the tunnel.
    public var ipv6Policy: IPv6Policy
    /// Whether the source needs an explicit IPv6 policy because its interface is IPv4-only with full IPv4 routes.
    public let showsIPv6PolicyChoice: Bool
    public private(set) var actionFailed = false
    public private(set) var isConfirming = false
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
        return profile
    }

    public var duplicates: [ImportDuplicate] {
        guard parsed != nil else { return [] }
        return existingProfiles.compactMap { existing in
            let sameName = existing.name.trimmingCharacters(in: .whitespacesAndNewlines)
                .caseInsensitiveCompare(name.trimmingCharacters(in: .whitespacesAndNewlines)) == .orderedSame
            let sameKey = existing.id != replacementTarget && existing.interface.publicKey == profile.interface.publicKey
            return sameName || sameKey ? ImportDuplicate(id: existing.id, sameName: sameName, samePublicKey: sameKey) : nil
        }
    }

    /// The tunnel Replace would overwrite: the first existing tunnel with the same name or key, whether or not it is
    /// already marked as replaced, so the choice stays on screen after it clears the key refusal.
    public var replacementCandidate: UUID? {
        guard parsed != nil else { return nil }
        let wanted = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let key = profile.interface.publicKey
        return existingProfiles.first {
            $0.name.trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare(wanted) == .orderedSame
                || $0.interface.publicKey == key
        }?.id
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
        guard let replacingID, replacingID == replacementCandidate else { return nil }
        return replacingID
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

    public var diagnostics: [ConfigDiagnostic] {
        // Revalidate edited fields. Only the original IPv6-policy diagnostic is replaced by current validation.
        guard parsed != nil else { return sourceDiagnostics }
        let validation = profile.validate(publicKeysInUse: Set(existingProfiles.filter { $0.id != replacementTarget }.map(\.interface.publicKey)))
        var seen = Set<ConfigDiagnostic>()
        return (sourceDiagnostics.filter { $0.code != .ipv6PolicyRequired } + validation).filter { seen.insert($0).inserted }
    }

    /// Errors that remain when the editable name is replaced with a valid one.
    public var sourceErrors: [ConfigDiagnostic] {
        guard parsed != nil else { return sourceDiagnostics.filter { $0.severity == .error } }
        var sourceProfile = profile
        sourceProfile.name = "Review"
        let validation = sourceProfile
            .validate(publicKeysInUse: Set(existingProfiles.filter { $0.id != replacementTarget }.map(\.interface.publicKey)))
        return (sourceDiagnostics.filter { $0.code != .ipv6PolicyRequired } + validation).filter { $0.severity == .error }
    }

    /// Whether changing the editable name can remove a current validation error.
    public var nameHasError: Bool {
        guard parsed != nil else { return false }
        let baseline = Set(TunnelProfile(name: "Review").validate())
        return TunnelProfile(name: name).validate().contains { $0.severity == .error && !baseline.contains($0) }
    }

    public var errors: [ConfigDiagnostic] {
        diagnostics.filter { $0.severity == .error }
    }

    public var warnings: [ConfigDiagnostic] {
        diagnostics.filter { $0.severity == .warning }
    }

    public var canImport: Bool {
        parsed != nil && errors.isEmpty && !isConfirming
    }

    /// Borrowed bytes are valid only during this callback. Owners must explicitly copy into their transaction.
    @discardableResult
    public func confirm(using action: (TunnelProfile, borrowing ParsedSecrets) throws -> Void) -> Bool {
        guard canImport, let parsed else { return false }
        isConfirming = true
        defer { isConfirming = false }
        do { try action(profile, parsed.value.secrets); actionFailed = false; return true }
        catch { actionFailed = true; return false }
    }
}

/// A reference wrapper permits an optional uniquely owned parse result without copying its keys.
private final class ReviewedConfiguration {
    let value: ParsedConfiguration
    init(_ value: consuming ParsedConfiguration) {
        self.value = value
    }
}
