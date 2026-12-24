// SPDX-License-Identifier: MIT

// No iOS guard: host unit tests read the iPhone and iPad tunnel page without a view. Main-actor isolated, as the
// on-demand form it summarises is.
import Foundation
import WGEXCore

/// The iPhone and iPad tunnel page as plain rows (SPEC 5.2 carried to iOS by SPEC 10): the status word with its switch,
/// then the Mac's Traffic, Addresses, Server, Protection (with Exclusions, DEC-087) and Advanced groups. Saved rows always
/// show; live rows show only while this tunnel is up, and a missing live value says "Unavailable". iOS measures totals, not
/// rates.
public struct IOSTunnelPagePresentation: Equatable, Sendable {
    /// Which device's words the page uses.
    public enum Device: Sendable {
        case iPhone, iPad
    }

    public struct Status: Equatable, Sendable {
        public let state: MacTunnelState
        /// The SPEC 3 status word beside the switch.
        public let word: String
        /// The second line; nil when the app has nothing true to say (Inactive, and Active without a recorded start).
        public let detail: String?
        /// The word or detail contains a countdown or an age, so it needs a clock. Everything else is static.
        public let followsClock: Bool
    }

    /// Only the status word and its detail at `now`: the part of the page that a clock tick can change. The view calls
    /// this alone on each tick, so a tick never rebuilds the route, address, server or protection groups.
    package static func liveStatus(
        profile: TunnelProfile, status: TunnelStatus, activeProfileID: UUID?, userInitiated: Bool, report: IOSReportState, now: Date,
    ) -> Status {
        makeStatus(
            profile: profile, status: status, activeProfileID: activeProfileID, userInitiated: userInitiated, report: report, now: now,
        ).status
    }

    private static func makeStatus(
        profile: TunnelProfile, status: TunnelStatus, activeProfileID: UUID?, userInitiated: Bool, report: IOSReportState, now: Date,
    ) -> (state: MacTunnelState, status: Status) {
        let isActive = activeProfileID == profile.id
        // "Inactive" is a claim: it is made only from a current report, or for a profile that is not the one a known owner
        // runs. A missing or interrupted report with no owner leaves every page unknown, not idle (#31).
        let claimsIdle = !isActive && (report == .current || activeProfileID != nil)
        let presentation = IOSStatusPresentation(
            status: isActive ? status : .idle, userInitiated: userInitiated, now: now, report: claimsIdle ? .current : report,
        )
        let state = claimsIdle ? .inactive : MacTunnelState(presentation: presentation.protection, status: isActive ? status : .idle)
        var clock = false
        if case .signInWindow = state { clock = true }
        if !claimsIdle, report != .current { clock = true }
        return (state, Status(
            state: state, word: state.word(now: now),
            detail: state.detailLine(presentation: presentation.protection, runningFor: nil), followsClock: clock,
        ))
    }

    public let title: String
    public let status: Status
    /// Groups after the status group, in SPEC 5.2 order.
    public let groups: [TunnelPageGroup]
    /// Every route over all servers, for the Routes page.
    public let routes: [String]
    /// Every exclusion in the core's spelling, for the Exclusions page.
    public let exclusions: [String]
    /// The same entries with an explicit state each: applies when connected, applied, or not applied and why.
    public let exclusionLines: [ExclusionLine]
    /// When the measured handshake happened, nil when none is known. The row's age is drawn from this by the view, so the
    /// age advances without rebuilding the page.
    public let handshakeAt: Date?

    /// `statistics` is this tunnel's own live sample, or nil; the caller never passes another tunnel's counters.
    public init(
        profile: TunnelProfile,
        status: TunnelStatus,
        activeProfileID: UUID?,
        userInitiated: Bool,
        statistics: TunnelStatistics?,
        protection: ProtectionPolicy,
        device: Device,
        now: Date = Date(),
        report: IOSReportState = .current,
        restartPending: Bool = false,
        signInPause: IOSSignInPause? = nil,
    ) {
        title = profile.name
        let isActive = activeProfileID == profile.id
        let (state, built) = Self.makeStatus(
            profile: profile, status: status, activeProfileID: activeProfileID, userInitiated: userInitiated, report: report, now: now,
        )
        self.status = built
        let up = isActive && report == .current && state.isUp
        let sample = up || (isActive && report == .current && state == .blocked) ? statistics : nil
        handshakeAt = MacLiveTunnelValues.handshake(sample)
        routes = TunnelPageRows.uniqueRoutes(profile)
        let plainExclusions = profile.exclusions.entries.map(\.text)
        // `measuredAt` is set once the VPN extension has answered for this session; before that nothing is said of exclusions.
        let exclusionReport = up && status.measuredAt != nil ? status : nil
        exclusions = TunnelPageRows.exclusionEntries(plainExclusions, report: exclusionReport)
        exclusionLines = ExclusionLine.lines(plainExclusions, report: exclusionReport, up: up)
        var groups: [TunnelPageGroup] = []
        if up {
            groups.append(TunnelPageGroup(id: "traffic", title: MacStrings.trafficGroup, rows: [
                TunnelPageRow("download", MacStrings.download, Self.total(sample, received: true)),
                TunnelPageRow("upload", MacStrings.upload, Self.total(sample, received: false)),
                TunnelPageRows.handshakeRow(sample, now: now),
            ]))
        } else if isActive, state == .blocked {
            groups.append(TunnelPageGroup(id: "traffic", title: MacStrings.trafficGroup, rows: [
                TunnelPageRows.handshakeRow(sample, now: now),
                TunnelPageRow("transfer", MacStrings.downloadAndUpload, MacStrings.unavailable),
            ]))
        }
        let addresses = TunnelPageRows.addresses(profile, routes: routes)
        if !addresses.isEmpty {
            groups.append(TunnelPageGroup(id: "addresses", title: MacStrings.addresses, rows: addresses))
        }
        for (index, peer) in profile.peers.enumerated() {
            let title = profile.peers.count == 1 ? MacStrings.serverGroup : MacStrings.serverNumber(index + 1)
            let rows = TunnelPageRows.server(peer, index: index, up: up, sample: sample)
            groups.append(TunnelPageGroup(id: "server.\(index)", title: title, rows: rows))
        }
        let notes = up ? TunnelPageRows.exclusionNotes(status) : []
        // A tunnel that is not finished has no VPN configuration to protect: the kill switch, local network, exclusions and
        // on-demand rows come with the editor's finishing save.
        if profile.isComplete {
            groups.append(Self.protectionGroup(
                profile,
                exclusions: plainExclusions,
                shown: exclusions,
                protection: protection,
                notes: notes,
                restartPending: restartPending,
                paused: signInPause?.profileID == profile.id,
            ))
        }
        groups.append(Self.advancedGroup(profile, up: up, sample: sample, device: device))
        self.groups = groups
    }

    private static func protectionGroup(
        _ profile: TunnelProfile, exclusions: [String], shown: [String], protection: ProtectionPolicy, notes: [String],
        restartPending: Bool, paused: Bool,
    ) -> TunnelPageGroup {
        // A saved change that the running session has not taken is not shown as in force.
        let killSwitch = protection.effectiveIOS.includeAllNetworks
        // While a Pause for Sign-In window is open the saved setting is on and the tunnel's configuration is not: neither word is
        // true alone, so the row says paused (the countdown is drawn beside it by the page).
        let killSwitchValue = paused ? PlatformStrings.killSwitchPaused : restartPending
            ? (killSwitch ? PlatformStrings.killSwitchOnAfterRestart : PlatformStrings.killSwitchOffAfterRestart)
            : (killSwitch ? MacStrings.killSwitchOn : MacStrings.off)
        let local = protection.effectiveIOS.excludeLocalNetworks
        let localValue = paused ? PlatformStrings.killSwitchPaused : restartPending
            ? (local ? PlatformStrings.localNetworkAllowedAfterRestart : PlatformStrings.localNetworkNotAllowedAfterRestart)
            : (local ? MacStrings.localNetworkAllowed : MacStrings.localNetworkNotAllowed)
        return TunnelPageGroup(id: "protection", title: MacStrings.protection, rows: [
            TunnelPageRow(
                "killSwitch", PlatformStrings.killSwitch, killSwitchValue, link: .protectionPage,
            ),
            TunnelPageRow("localNetwork", MacStrings.localNetwork, localValue, link: .protectionPage),
            TunnelPageRows.exclusionsRow(exclusions, shown: shown),
            TunnelPageRow(
                "onDemand", MacStrings.connectOnDemand, IOSOnDemandForm(policy: profile.onDemand).activationSummary, link: .onDemand,
            ),
        ], note: notes.isEmpty ? nil : notes.joined(separator: "\n"))
    }

    private static func advancedGroup(_ profile: TunnelProfile, up: Bool, sample: TunnelStatistics?, device: Device) -> TunnelPageGroup {
        var rows: [TunnelPageRow] = []
        if up {
            rows.append(TunnelPageRow("interface", MacStrings.interface, sample?.interfaceName ?? MacStrings.unavailable))
        }
        rows.append(TunnelPageRow("mtu", MacStrings.mtu, profile.interface.mtu.map(String.init) ?? MacStrings.automatic))
        let keyLabel = device == .iPad ? PlatformStrings.thisIPadsPublicKey : PlatformStrings.thisIPhonesPublicKey
        rows.append(TunnelPageRows.keyRow("publicKey", keyLabel, profile.interface.publicKey))
        return TunnelPageGroup(id: "advanced", title: MacStrings.advancedGroup, rows: rows)
    }

    /// Bytes across every peer of the sample, never an invented zero.
    private static func total(_ sample: TunnelStatistics?, received: Bool) -> String {
        MacLiveTunnelValues.total(sample, received: received).map(UIFormat.bytes) ?? MacStrings.unavailable
    }

    /// The short word after a tunnel's name on the first screen; nil while inactive (SPEC 5.1).
    public static func listWord(
        profileID: UUID, status: TunnelStatus, activeProfileID: UUID?, userInitiated: Bool, report: IOSReportState = .current,
    ) -> String? {
        guard activeProfileID == profileID else { return nil }
        let presentation = IOSStatusPresentation(status: status, userInitiated: userInitiated, report: report)
        return MacTunnelState(presentation: presentation.protection, status: status).sidebarWord
    }
}
