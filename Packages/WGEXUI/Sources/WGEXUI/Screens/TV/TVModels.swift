// SPDX-License-Identifier: MIT

import Foundation
import Observation
import WGEXCore

/// tvOS policy preferences; routing enforcement remains a provider responsibility.
public nonisolated struct TVSettings: Codable, Sendable, Equatable {
    public var alwaysOn = true
    public var allowLAN = true
    public var dnsPolicy: DNSPolicy = .tunnelAll
    public var eventsOnScreen = false
    public var privacyAccepted = false
    public init() {}

    public func applying(to source: TunnelProfile) -> TunnelProfile {
        var profile = source
        profile.onDemand = alwaysOn ? .always(exceptSSIDs: []) : .off
        profile.protection.tv = TVProtection(enforceRoutes: true, allowLAN: allowLAN)
        profile.protection.dnsPolicy = dnsPolicy
        return profile
    }
}

/// What this build of the Apple TV app can do. Every screen words and offers its actions by it, so none promises more.
public nonisolated enum TVCapability: Sendable {
    /// No tunnel is wired: nothing connects, and no profile can be added, changed or received.
    case unavailable
    /// Development builds: profiles are stored, and connecting is only simulated.
    case simulated

    public var canUseTunnels: Bool {
        self == .simulated
    }

    /// Stays visible in every screen and sheet.
    public var notice: String {
        switch self {
        case .unavailable: PlatformStrings.tvUnavailableNotice
        case .simulated: PlatformStrings.tvSimulatedNotice
        }
    }

    public var firstRunMessage: String {
        switch self {
        case .unavailable: PlatformStrings.tvUnavailableFirstRun
        case .simulated: PlatformStrings.tvSimulatedFirstRun
        }
    }
}

/// Strict TV mapping, including impossible reports during transitional phases.
public nonisolated enum TVConnectionState {
    /// What the Connection and Profiles tabs both show, so they agree on the state, its age and the next action.
    /// Without a tunnel there is no report that could be fresh or stale, so the state says that instead.
    public static func presentation(
        _ status: TunnelStatus, capability: TVCapability, sampledAt: Date?, now: Date,
    ) -> ProtectionPresentation {
        guard capability.canUseTunnels else {
            return ProtectionPresentation(
                verdict: .unknown, glyph: ProtectionVerdict.unknown.glyph, ring: .none, colour: .unknown,
                primary: PlatformStrings.tvCannotConnect, secondary: PlatformStrings.tvNothingProtected, action: .connect,
            )
        }
        return presentation(status, now: now, staleness: Staleness.evaluate(lastUpdate: sampledAt, now: now))
    }

    public static func presentation(_ status: TunnelStatus, now: Date = Date(), staleness: Staleness = .fresh) -> ProtectionPresentation {
        var safe = status
        let inconsistent = switch (status.protection, status.phase) {
        case (.blocked, _), (.captiveWindow, _), (_, .captiveWindow): true
        default: false
        }
        if inconsistent {
            safe.protection = .unknown
        }
        return ProtectionPresentation(status: safe, context: ProtectionContext(
            platform: .tvOS, now: now, staleness: staleness,
            unknownReason: inconsistent ? .inconsistentState : .extensionUnavailable,
        ))
    }

    public static func isRunning(_ phase: TunnelPhase) -> Bool {
        switch phase {
        case .active, .preparing, .configuring, .reasserting, .stopping: true
        default: false
        }
    }

    /// Impossible protection events must not reintroduce a blocking claim in the timeline.
    public static func events(_ events: [TunnelEvent]) -> [TunnelEvent] {
        events.map { event in
            var safe = event
            switch event.kind {
            case .protectionChanged(.blocked), .protectionChanged(.captiveWindow): safe.kind = .protectionChanged(.unknown)
            default: break
            }
            return safe
        }
    }
}

/// The native field necessarily holds text transiently; it is cleared before review and on dismissal.
@MainActor @Observable
public final class TVPasteImportModel: CustomStringConvertible, CustomReflectable {
    public var text = ""
    public private(set) var review: ImportReviewModel?
    public init() {}
    public var description: String {
        "TVPasteImportModel(<redacted>)"
    }

    public var customMirror: Mirror {
        Mirror(self, children: EmptyCollection<Mirror.Child>())
    }

    /// Whether the tunnel under review drops IPv6 outside it, with the choice made in the review; the screen says so.
    public var blocksOutsideIPv6: Bool {
        review?.profile.effectiveIPv6Policy == .blockOutside
    }

    public func prepare(existing: [TunnelProfile] = []) {
        prepare(bytes: Array(text.utf8), existing: existing)
    }

    /// Imports owned bytes and wipes them before returning, without a secret-bearing String.
    public func prepare(bytes input: consuming [UInt8], existing: [TunnelProfile] = []) {
        var bytes = input
        text = ""; review = nil
        defer { _ = bytes.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
        do {
            var parsed = try parseWgQuick(&bytes)
            parsed.profile.name = "Apple TV"
            parsed.profile.onDemand = .always(exceptSSIDs: [])
            let reviewed = try ParsedConfiguration(
                profile: parsed.profile,
                diagnostics: parsed.diagnostics.filter { $0.code != .ipv6PolicyRequired },
                secrets: Self.copySecrets(parsed.secrets),
                original: parsed.original,
            )
            review = ImportReviewModel(parsed: reviewed, existingProfiles: existing)
        } catch let error as ConfigParseError {
            review = ImportReviewModel(parseError: error, existingProfiles: existing)
        } catch {
            review = ImportReviewModel(parseError: .diagnostics([
                ConfigDiagnostic(severity: .error, code: .invalidKey),
            ]), existingProfiles: existing)
        }
    }

    private static func copySecrets(_ source: borrowing ParsedSecrets) throws -> ParsedSecrets {
        var bytes = try SecretBytes(zeroedCount: source.references.count * 32)
        var references: [SecretRef: Range<Int>] = [:]
        for (index, reference) in source.references.keys.enumerated() {
            let range = index * 32 ..< (index + 1) * 32
            try source.withKey(reference) { key in
                bytes.withUnsafeMutableBytes { destination in
                    UnsafeMutableRawBufferPointer(rebasing: destination[range]).copyMemory(from: key)
                }
            }
            references[reference] = range
        }
        return try ParsedSecrets(bytes: bytes, references: references)
    }

    public func clear() {
        text = ""; review = nil
    }
}
