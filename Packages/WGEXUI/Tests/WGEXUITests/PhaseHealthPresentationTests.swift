// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXUI

/// Issues #30, #31 and #44 on the shared presenters and the iPhone and iPad page: phase beside health, the report
/// lifecycle, and rows that tell saved, observed, stale, missing and zero apart.
private struct PhaseHealthPresentationTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let generation = Generation(rawValue: 7)

    private func status(_ phase: TunnelPhase, _ protection: ProtectionState, owner: UUID? = nil) -> TunnelStatus {
        var status = TunnelStatus.idle
        status.phase = phase
        status.protection = protection
        status.activeProfileID = owner
        return status
    }

    private func presentation(_ status: TunnelStatus, platform: ProtectionContext.Platform = .iOS) -> ProtectionPresentation {
        ProtectionPresentation(status: status, context: ProtectionContext(platform: platform, now: now))
    }

    private func profile(_ name: String = "Home") throws -> TunnelProfile {
        var profile = TunnelProfile(name: name)
        profile.interface.addresses = try [IPAddressRange("10.8.0.2/24")]
        profile.peers = try [.init(
            publicKey: profile.interface.publicKey, allowedIPs: [.allIPv4], endpoint: Endpoint("vpn.example.net:51820"),
            persistentKeepalive: nil,
        )]
        return profile
    }

    private func page(
        _ profile: TunnelProfile, _ status: TunnelStatus, active: UUID?, report: IOSReportState = .current,
        statistics: TunnelStatistics? = nil,
    ) -> IOSTunnelPagePresentation {
        IOSTunnelPagePresentation(
            profile: profile, status: status, activeProfileID: active, userInitiated: true, statistics: statistics,
            protection: ProtectionPolicy(ipv6Policy: .tunnel), device: .iPhone, now: now, report: report,
        )
    }

    // MARK: #30

    @Test(arguments: [ProtectionContext.Platform.mac, .iOS])
    func `a stopping tunnel keeps no settled verdict wording`(platform: ProtectionContext.Platform) {
        let stopping = presentation(status(.stopping(generation, reason: .userRequested), .protected), platform: platform)
        #expect(stopping.primary == PhaseStrings.disconnecting)
        #expect(stopping.primary != MacStrings.protected)
        #expect(stopping.ring == .indeterminate)
        #expect(stopping.colour == .unknown)
        #expect(stopping.secondary.contains(PhaseStrings.stoppingTheTunnel))
        #expect(stopping.action == .disconnect)
    }

    @Test func `a stopping tunnel maps to its own word on every list`() {
        let stopped = status(.stopping(generation, reason: .userRequested), .protected)
        let state = MacTunnelState(presentation: presentation(stopped), status: stopped)
        #expect(state == .other(PhaseStrings.deactivating))
        #expect(state.word(now: now) == PhaseStrings.deactivating)
        #expect(state.sidebarWord == PhaseStrings.deactivating)
        #expect(!state.isUp)
    }

    @Test func `connecting and reconnecting retain what happens to traffic while waiting`() {
        let connecting = presentation(status(.preparing(generation), .blocked))
        #expect(connecting.secondary.contains(MacStrings.trafficOutsideTheTunnelIs))
        let reconnecting = presentation(status(.reasserting(generation, reason: .pathChanged), .unprotected))
        #expect(reconnecting.secondary.contains(MacStrings.networkChangedChecking))
        #expect(reconnecting.secondary.contains(MacStrings.unprotectedMeanwhile))
    }

    @Test func `the second line differs for connecting and reconnecting and is never the generic wait`() {
        let connecting = status(.preparing(generation), .blocked)
        let reasserting = status(.reasserting(generation, reason: .wake), .blocked)
        let first = MacTunnelState.activating.detailLine(presentation: presentation(connecting), runningFor: nil)
        let second = MacTunnelState.reconnecting.detailLine(presentation: presentation(reasserting), runningFor: nil)
        #expect(first != second)
        #expect(first != MacStrings.menuWaiting)
        #expect(second != MacStrings.menuWaiting)
    }

    @Test func `duration is supporting information and a missing start never reads as Unavailable`() {
        let active = presentation(status(.active(generation), .protected))
        let with = MacTunnelState.active.detailLine(presentation: active, runningFor: "3 h 12 min")
        #expect(with?.contains(active.secondary.trimmingCharacters(in: CharacterSet(charactersIn: "."))) == true)
        #expect(with?.hasSuffix(PhaseStrings.runningFor("3 h 12 min") + ".") == true)
        let without = MacTunnelState.active.detailLine(presentation: active, runningFor: nil)
        #expect(without == active.secondary)
        #expect(without?.contains(MacStrings.unavailable) == false)
    }

    @Test(arguments: [
        (TunnelHealth.Level.unresponsive, "The peer is not responding"),
        (.offline, PhaseStrings.noNetworkAvailable),
        (.degraded(reason: "slow"), "Waiting for the peer"),
    ])
    func `a health problem is shown beside blocked unprotected and unsupported states`(level: TunnelHealth.Level, text: String) {
        for protection in [ProtectionState.blocked, .unprotected, .unsupported] {
            var state = status(.active(generation), protection)
            state.health = TunnelHealth(level: level, lastHandshake: nil, rxRate: 0, txRate: 0)
            let shown = presentation(state)
            #expect(shown.secondary.contains(text), "\(protection)")
            #expect(shown.healthChip != nil)
            #expect(!shown.secondary.contains("Connected"), "health never claims Connected beside \(protection)")
        }
    }

    @Test func `healthy tunnels add no extra health clause`() {
        var state = status(.active(generation), .unprotected)
        state.health = TunnelHealth(level: .healthy, lastHandshake: now, rxRate: 1, txRate: 1)
        #expect(presentation(state).secondary == MacStrings.trafficCanLeaveOutsideTheTunnel)
    }

    // MARK: #31

    @Test func `during initial load a missing report implies no settled connection`() throws {
        let home = try profile()
        let waiting = page(home, .idle, active: nil, report: .waiting)
        #expect(waiting.status.state == .unknown)
        #expect(waiting.status.word != MacStrings.inactive)
        #expect(waiting.status.detail == PhaseStrings.waitingForFirstReport)
        let notice = IOSStatusPresentation.notice(
            status: .idle, report: .waiting, activeProfileID: nil, knownProfileIDs: [home.id], now: now,
        )
        #expect(notice?.kind == .waiting)
        #expect(notice?.action == nil)
    }

    @Test func `ending an established stream withdraws the confirmation and offers a next step`() throws {
        let home = try profile()
        let running = status(.active(generation), .protected, owner: home.id)
        let current = page(home, running, active: home.id)
        #expect(current.status.state == .active)
        let ended = page(home, running, active: home.id, report: .interrupted(lastReport: now.addingTimeInterval(-40)))
        #expect(ended.status.state == .unknown)
        #expect(ended.status.detail?.contains(PhaseStrings.confirmationWithdrawn) == true)
        #expect(ended.status.detail?.contains(PhaseStrings.lastReport("40 s ago")) == true)
        #expect(!ended.groups.map(\.id).contains("traffic"))
        let statusLine = IOSStatusPresentation(
            status: running, userInitiated: false, now: now, report: .interrupted(lastReport: nil),
        )
        #expect(statusLine.protection.verdict == .stale)
        #expect(statusLine.protection.action == .checkAgain)
        let notice = IOSStatusPresentation.notice(
            status: running, report: .interrupted(lastReport: nil), activeProfileID: home.id, knownProfileIDs: [home.id], now: now,
        )
        #expect(notice?.kind == .interrupted)
        #expect(notice?.action == .checkAgain)
    }

    @Test func `an interrupted stream does not call the other saved profiles failed or active`() throws {
        let home = try profile()
        let cabin = try profile("Cabin")
        let running = status(.active(generation), .protected, owner: home.id)
        let other = page(cabin, running, active: home.id, report: .interrupted(lastReport: now))
        #expect(other.status.state == .inactive)
    }

    @Test func `an unattributed failure is one application notice and no profile page is marked failed`() throws {
        let home = try profile()
        let cabin = try profile("Cabin")
        let failed = status(.failed(.timedOut, blockedByPolicy: false, needsSecrets: false), .unprotected)
        let known: Set<UUID> = [home.id, cabin.id]
        let notice = try #require(IOSStatusPresentation.notice(
            status: failed, report: .current, activeProfileID: nil, knownProfileIDs: known, now: now,
        ))
        #expect(notice.kind == .unattributedFailure)
        #expect(notice.title == PhaseStrings.unattributedFailureTitle)
        #expect(notice.detail.contains(PhaseStrings.reportNamesNoTunnel))
        #expect(notice.action != .reconnect)
        for saved in [home, cabin] {
            let shown = page(saved, failed, active: nil)
            #expect(shown.status.state == .inactive)
            #expect(shown.status.detail == nil)
        }
    }

    @Test func `a fresh report restores the correct owner and the notice goes`() throws {
        let home = try profile()
        let cabin = try profile("Cabin")
        let failed = status(.failed(.timedOut, blockedByPolicy: false, needsSecrets: false), .unprotected, owner: home.id)
        #expect(IOSStatusPresentation.notice(
            status: failed, report: .current, activeProfileID: home.id, knownProfileIDs: [home.id, cabin.id], now: now,
        ) == nil)
        #expect(page(home, failed, active: home.id).status.state != .inactive)
        #expect(page(cabin, failed, active: home.id).status.state == .inactive)
    }

    @Test func `an owner that is not a saved profile is unattributed`() throws {
        let home = try profile()
        let failed = status(.failed(.timedOut, blockedByPolicy: true, needsSecrets: false), .blocked, owner: UUID())
        let notice = IOSStatusPresentation.notice(
            status: failed, report: .current, activeProfileID: nil, knownProfileIDs: [home.id], now: now,
        )
        #expect(notice?.kind == .unattributedFailure)
        #expect(notice?.action == .disconnect)
    }

    @Test func `the list word follows the report state for the owner only`() throws {
        let home = try profile()
        let running = status(.active(generation), .protected, owner: home.id)
        #expect(IOSTunnelPagePresentation.listWord(
            profileID: home.id, status: running, activeProfileID: home.id, userInitiated: false,
        ) == MacStrings.active)
        #expect(IOSTunnelPagePresentation.listWord(
            profileID: home.id, status: running, activeProfileID: home.id, userInitiated: false,
            report: .interrupted(lastReport: nil),
        ) == MacStrings.menuUnknown)
        #expect(IOSTunnelPagePresentation.listWord(
            profileID: UUID(), status: running, activeProfileID: home.id, userInitiated: false, report: .waiting,
        ) == nil)
    }

    // MARK: #44

    @Test func `long synthetic addresses names and lists are inspectable in full with prefixes`() throws {
        var home = try profile()
        let name = String(repeating: "a", count: 63) + ".vpn.example.net"
        home.peers[0].endpoint = try Endpoint("\(name):51820")
        home.interface.addresses = try (1 ... 4).map { try IPAddressRange("fd00:8::\($0)/64") }
        home.peers[0].allowedIPs = try (1 ... 6).map { try IPAddressRange("198.51.100.\($0)/32") }
        let shown = page(home, status(.active(generation), .protected, owner: home.id), active: home.id)
        let rows = shown.groups.flatMap(\.rows)
        let host = try #require(rows.first { $0.id == "peer.0.name" })
        #expect(host.isInspectable)
        #expect(host.inspection == [name])
        let v6 = try #require(rows.first { $0.id == "ipv6Address" })
        #expect(v6.value == "fd00:8::1/64 and 3 more")
        #expect(v6.inspection.count == 4)
        #expect(v6.inspection.allSatisfy { $0.hasSuffix("/64") })
        let routes = try #require(rows.first { $0.id == "routes" })
        #expect(routes.inspection == shown.routes)
        #expect(routes.copyActionTitle == PhaseStrings.copyFullValue)
    }

    @Test func `a copy of something already complete is just Copy`() throws {
        let home = try profile()
        let row = try #require(page(home, .idle, active: nil).groups.flatMap(\.rows).first { $0.id == "tunnelAddress" })
        #expect(row.value == "10.8.0.2/24")
        #expect(!row.isAbbreviated)
        #expect(row.copyActionTitle == PhaseStrings.copy)
    }

    @Test func `no row carries a masked or private value`() throws {
        let home = try profile()
        let shown = page(home, .idle, active: nil)
        let rows = shown.groups.flatMap(\.rows)
        #expect(rows.map(\.id) == [
            "tunnelAddress", "routes", "peer.0.name", "peer.0.publicKey",
            "forceAllTraffic", "localNetwork", "exclusions", "onDemand", "mtu", "publicKey",
        ])
        for row in rows {
            for text in [row.value, row.copyValue] + row.entries {
                #expect(!text.contains(EditorKeyMask.token), "\(row.id)")
                #expect(!text.lowercased().contains("private"), "\(row.id)")
            }
        }
    }

    @Test func `missing never observed and measured zero stay distinct`() throws {
        let home = try profile()
        let key = home.interface.publicKey
        let zero = TunnelStatistics(
            generation: 7, sampledAt: now, interfaceName: "utun4", listenPort: nil,
            peers: [.init(publicKey: key, endpoint: nil, lastHandshake: nil, rxBytes: 0, txBytes: 0, persistentKeepalive: nil)],
        )
        let running = status(.active(generation), .protected, owner: home.id)
        let measured = page(home, running, active: home.id, statistics: zero).groups.flatMap(\.rows)
        #expect(measured.first { $0.id == "download" }?.value == "0 B")
        #expect(measured.first { $0.id == "lastHandshake" }?.value == "No handshake yet")
        #expect(measured.first { $0.id == "peer.0.address" }?.value == PhaseStrings.notObservedYet)
        let missing = page(home, running, active: home.id, statistics: nil).groups.flatMap(\.rows)
        #expect(missing.first { $0.id == "download" }?.value == MacStrings.unavailable)
        #expect(missing.first { $0.id == "lastHandshake" }?.value == MacStrings.unavailable)
        #expect(missing.first { $0.id == "peer.0.address" }?.value == MacStrings.unavailable)
    }
}

private extension PhaseHealthPresentationTests {
    @Test func `ages rates and totals share one set of compact units`() {
        let past = now.addingTimeInterval(-90)
        #expect(UIFormat.ago(past, now: now) == "1 min ago")
        #expect(UIFormat.bytes(999) == "999 B")
        #expect(UIFormat.bytes(1500) == "1.5 kB")
        #expect(UIFormat.rate(1500) == "1.5 kB/s")
        #expect(UIFormat.rate(-1) == MacStrings.unavailable)
        #expect(UIFormat.staleBytes(1500, since: past, now: now) == "1.5 kB, last measured 1 min ago")
        let handshake = TunnelPageRows.handshakeRow(
            TunnelStatistics(
                generation: 1, sampledAt: now, interfaceName: "utun1", listenPort: nil,
                peers: [.init(
                    publicKey: TunnelProfile(name: "K").interface.publicKey, endpoint: nil, lastHandshake: past, rxBytes: 1, txBytes: 1,
                    persistentKeepalive: nil,
                )],
            ),
            now: now,
        )
        #expect(handshake.value == UIFormat.ago(past, now: now))
    }
}
