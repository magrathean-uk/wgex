// SPDX-License-Identifier: MIT

// No iOS guard: host unit tests compile this presentation mapping.
import Foundation
import WGEXCore

/// Public configuration only. No secret reference or secret bytes enter the view data.
public nonisolated struct IOSInfoField: Identifiable, Sendable, Hashable {
    public let id: String
    public let title: String
    public let value: String
    public var monospaced = false
}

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
    public let handshake: StatValue
    // Rates are not sampled on iOS; health's default zero rates are not measurements.
    public let download: StatValue = .unavailable
    public let upload: StatValue = .unavailable
    /// Totals across every peer of the live sample; unavailable without one, never an invented zero.
    public let received: StatValue
    public let sent: StatValue
    private let now: Date
    private let peers: [PeerStatistics]?

    /// `statistics` is the active tunnel's live sample, passed only for the tunnel it belongs to.
    public init(
        status: TunnelStatus,
        userInitiated: Bool,
        now: Date = Date(),
        staleness: Staleness = .fresh,
        statistics: TunnelStatistics? = nil,
        report: IOSReportState = .current,
    ) {
        let context = ProtectionContext(
            platform: .iOS, now: now, staleness: staleness,
            userInitiated: userInitiated, unknownReason: .extensionUnavailable,
        )
        let presentation = switch report {
        case .current: ProtectionPresentation(status: status, context: context)
        case .waiting: Self.waiting()
        case let .interrupted(lastReport): Self.interrupted(lastReport: lastReport, now: now)
        }
        protection = presentation
        self.now = now
        // Measurements belong to a current report only; an interrupted or missing one withdraws them.
        let statistics = report == .current ? statistics : nil
        peers = statistics?.peers
        let latest: Date? = report == .current
            ? statistics?.peers.compactMap(\.lastHandshake).max() ?? status.health.lastHandshake
            : nil
        if let latest {
            handshake = .age(since: latest, now: now)
        } else if statistics != nil {
            handshake = .text(Self.noHandshake)
        } else {
            handshake = .unavailable
        }
        received = statistics.map { .bytes(Self.total($0.peers.map(\.rxBytes))) } ?? .unavailable
        sent = statistics.map { .bytes(Self.total($0.peers.map(\.txBytes))) } ?? .unavailable
    }

    public static let noHandshake = "No handshake yet"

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

    public func peerHandshakeText(peerCount: Int) -> String {
        peerCount == 1 ? handshake.text : "Not sampled per peer"
    }

    /// Latest handshake, data received and data sent for one peer, from the live sample when it lists that peer.
    public func peerCounters(_ publicKey: PublicKey, peerCount: Int) -> [IOSInfoField] {
        let key = publicKey.base64
        guard let sample = peers?.first(where: { $0.publicKey == publicKey }) else {
            return [
                IOSInfoField(id: key + ".handshake", title: "Latest handshake", value: peerHandshakeText(peerCount: peerCount)),
                IOSInfoField(id: key + ".received", title: "Data received", value: StatValue.unavailable.text),
                IOSInfoField(id: key + ".sent", title: "Data sent", value: StatValue.unavailable.text),
            ]
        }
        let handshake = sample.lastHandshake.map { UIFormat.ago($0, now: now) } ?? Self.noHandshake
        return [
            IOSInfoField(id: key + ".handshake", title: "Latest handshake", value: handshake),
            IOSInfoField(id: key + ".received", title: "Data received", value: UIFormat.bytes(sample.rxBytes)),
            IOSInfoField(id: key + ".sent", title: "Data sent", value: UIFormat.bytes(sample.txBytes)),
        ]
    }

    /// Saturating sum, so a corrupt counter never traps.
    private static func total(_ values: [UInt64]) -> UInt64 {
        values.reduce(0) { sum, value in
            let (result, overflow) = sum.addingReportingOverflow(value)
            return overflow ? .max : result
        }
    }

    public static func details(_ profile: TunnelProfile) -> [IOSInfoField] {
        var fields = [
            IOSInfoField(id: "addresses", title: "Addresses", value: available(profile.interface.addresses.map(\.stringRepresentation))),
            IOSInfoField(
                id: "dns",
                title: "DNS",
                value: available(profile.interface.dns.map(\.stringRepresentation), fallback: "Not configured"),
            ),
            IOSInfoField(id: "mtu", title: "MTU", value: profile.interface.mtu.map(String.init) ?? "Automatic"),
            IOSInfoField(id: "publicKey", title: "Public key", value: profile.interface.publicKey.base64, monospaced: true),
        ]
        for (index, peer) in profile.peers.enumerated() {
            let prefix = "peer.\(index)."
            let title = "Peer \(index + 1)"
            fields += [
                IOSInfoField(
                    id: prefix + "endpoint",
                    title: title + " endpoint",
                    value: peer.endpoint.map(EndpointText.format) ?? "No endpoint",
                ),
                IOSInfoField(
                    id: prefix + "allowedIPs",
                    title: title + " allowed IPs",
                    value: available(peer.allowedIPs.map(\.stringRepresentation)),
                ),
                IOSInfoField(
                    id: prefix + "keepalive",
                    title: title + " persistent keepalive",
                    value: peer.persistentKeepalive.map { "Every \($0) seconds" } ?? "Off",
                ),
                IOSInfoField(id: prefix + "publicKey", title: title + " public key", value: peer.publicKey.base64, monospaced: true),
            ]
        }
        return fields
    }

    /// Configured settings, separate from the measured state in the connection card.
    public static func protectionFields(policy: ProtectionPolicy, onDemand: OnDemandPolicy) -> [IOSInfoField] {
        let demand: String = switch onDemand {
        case .off: "Off"
        case let .always(names): names.isEmpty ? "Always" : "Always except trusted networks"
        case let .wifiOnly(names): names.isEmpty ? "Wi-Fi only" : "Wi-Fi only except trusted networks"
        case .cellularOnly: "Cellular only"
        case .interfaces: "Mac only"
        case let .iosInterfaces(interfaces): onDemandLabel(interfaces)
        }
        return [
            IOSInfoField(id: "force", title: PlatformStrings.killSwitch, value: policy.effectiveIOS.includeAllNetworks ? "On" : "Off"),
            IOSInfoField(id: "lan", title: "Allow local network", value: policy.effectiveIOS.excludeLocalNetworks ? "On" : "Off"),
            IOSInfoField(id: "onDemand", title: IOSOnDemandStrings.detailRow, value: demand),
        ]
    }

    private static func onDemandLabel(_ interfaces: OnDemandIOSInterfaces) -> String {
        let base: String
        switch interfaces {
        case .cellularOnly: return "Cellular only"
        case .wifiOnly: base = "Wi-Fi only"
        case .wifiOrCellular: base = "Wi-Fi or cellular"
        }
        return switch interfaces.ssidMatch ?? .anySSID {
        case .anySSID: base
        case .onlySSIDs: base + ", listed Wi-Fi networks only"
        case .exceptSSIDs: base + " except trusted networks"
        }
    }

    private static func available(_ values: [String], fallback: String = "None") -> String {
        values.isEmpty ? fallback : values.joined(separator: ", ")
    }
}
