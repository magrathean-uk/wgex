// SPDX-License-Identifier: MIT
import Foundation

/// The result of reviewing one parsed configuration against the tunnels already saved.
public struct ImportEvaluation: Sendable, Equatable {
    /// A saved tunnel with the same name or the same public key: the one a replacement would overwrite.
    public var candidate: UUID?
    /// The candidate, when the caller chose to replace it.
    public var target: UUID?
    /// The file is unfinished (`TunnelProfile.isComplete`) and the candidate is a complete tunnel: it can only be added as a
    /// new tunnel, never replace it.
    public var replacementRefusedUnfinished: Bool
    public var duplicates: [Duplicate]
    public var diagnostics: [ConfigDiagnostic]
    /// Errors that remain when the editable name is replaced with a valid one.
    public var sourceErrors: [ConfigDiagnostic]
    public var nameHasError: Bool

    public struct Duplicate: Sendable, Hashable {
        public let id: UUID
        public let sameName: Bool
        public let samePublicKey: Bool
    }
}

/// The import review rules, shared by the app's review sheet and `wgex import`, so both say the same thing about a file.
public enum ImportRules {
    /// One pass over a reviewed configuration. `profile` carries the name and IPv6 choice the review currently holds.
    /// `admitsDrafts` is true where a tunnel may be stored without an address or a server (the Mac, `wgex import`): those
    /// files are then offered with a warning instead of refused. It does not apply to replacing a complete tunnel, which
    /// cannot be saved back to an unfinished one (`MacProfileRepository`).
    public static func evaluate(
        profile current: TunnelProfile, name: String, sourceDiagnostics: [ConfigDiagnostic],
        existing: [TunnelProfile], replacing: UUID?, admitsDrafts: Bool = false,
    ) -> ImportEvaluation {
        let wanted = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let key = current.interface.publicKey
        let candidate = existing.first {
            $0.name.trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare(wanted) == .orderedSame
                || $0.interface.publicKey == key
        }?.id
        // An unfinished file never replaces a complete tunnel: it could not be saved back to one, and a running one would restart
        // with nothing to route.
        let refused = !current.isComplete && existing.first(where: { $0.id == candidate })?.isComplete == true
        let target = replacing != nil && replacing == candidate && !refused ? replacing : nil
        let duplicates = existing.compactMap { other -> ImportEvaluation.Duplicate? in
            let sameName = other.name.trimmingCharacters(in: .whitespacesAndNewlines)
                .caseInsensitiveCompare(wanted) == .orderedSame
            let sameKey = other.id != target && other.interface.publicKey == key
            return sameName || sameKey ? ImportEvaluation.Duplicate(id: other.id, sameName: sameName, samePublicKey: sameKey) : nil
        }
        // Revalidate edited fields. Only the original IPv6-policy diagnostic is replaced by current validation, and so are the
        // parser's findings about what is missing: they are recomputed for what this platform may store. So are the DNS route
        // warnings, which Convert can settle; a missing resolver stays noted only while there is none.
        let inUse = Set(existing.filter { $0.id != target }.map(\.interface.publicKey))
        let drafts = admitsDrafts && existing.first(where: { $0.id == target })?.isComplete != true
        let recomputed: Set<ConfigDiagnostic.Code> = [.ipv6PolicyRequired, .ipv6BlockedIPv4Only, .noAllowedIPs, .dnsOutsideAllowedIPs]
        let carried = sourceDiagnostics.filter { issue in
            !recomputed.contains(issue.code) && !(issue.code == .missingDNS && !current.interface.dns.isEmpty)
                && !(drafts && (issue.code == .noAddresses || issue.code == .noPeers))
        }
        func review(_ profile: TunnelProfile) -> [ConfigDiagnostic] {
            (drafts ? profile.storageDiagnostics(publicKeysInUse: inUse) : profile.validate(publicKeysInUse: inUse))
                + profile.unfinishedWarnings(draftsAllowed: drafts)
        }
        var seen = Set<ConfigDiagnostic>()
        let diagnostics = (carried + review(current)).filter { seen.insert($0).inserted }
        var renamed = current
        renamed.name = "Review"
        let sourceErrors = (carried + review(renamed)).filter { $0.severity == .error }
        let baseline = Set(TunnelProfile(name: "Review").validate())
        let nameHasError = TunnelProfile(name: name).validate().contains { $0.severity == .error && !baseline.contains($0) }
        return ImportEvaluation(
            candidate: candidate, target: target, replacementRefusedUnfinished: refused, duplicates: duplicates, diagnostics: diagnostics,
            sourceErrors: sourceErrors, nameHasError: nameHasError,
        )
    }

    /// `name`, or `name 2`, `name 3`… when a saved tunnel already has it (names compare without regard to case). The base is
    /// shortened so the numbered name still fits the name limit. `suffixed` joins a name and its number.
    public static func uniqueName(
        _ name: String, among profiles: [TunnelProfile],
        suffixed: (String, String) -> String = { "\($0) \($1)" },
    ) -> String {
        uniqueName(name, taken: Set(profiles.map { $0.name.lowercased() }), suffixed: suffixed)
    }

    /// The same for a caller that names many tunnels at once: `names` are the lowercased names already taken.
    public static func uniqueName(
        _ name: String, taken names: Set<String>,
        suffixed: (String, String) -> String = { "\($0) \($1)" },
    ) -> String {
        var candidate = name
        var suffix = 2
        while names.contains(candidate.lowercased()) {
            let overhead = suffixed("", String(suffix)).count
            let base = String(name.prefix(max(1, ParseLimits.default.maximumNameCharacters - overhead)))
            candidate = suffixed(base, String(suffix)); suffix += 1
        }
        return candidate
    }
}
