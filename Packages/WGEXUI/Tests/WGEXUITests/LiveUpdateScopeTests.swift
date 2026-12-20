// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXUI

/// #52: a clock tick changes only time-dependent text; missing stays distinct from zero.
private struct LiveUpdateScopeTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let generation = Generation(rawValue: 7)

    private func profile() throws -> TunnelProfile {
        var profile = TunnelProfile(name: "Home")
        profile.interface.addresses = try [IPAddressRange("10.8.0.2/24")]
        profile.peers = try [.init(
            publicKey: profile.interface.publicKey, allowedIPs: [.allIPv4],
            endpoint: Endpoint("vpn.example.net:51820"), persistentKeepalive: 25,
        )]
        return profile
    }

    private func active() -> TunnelStatus {
        var status = TunnelStatus.idle
        status.phase = .active(generation)
        status.protection = .protected
        return status
    }

    private func sample(_ profile: TunnelProfile, rx: UInt64 = 0, handshake: Date? = nil) -> TunnelStatistics {
        TunnelStatistics(generation: 7, sampledAt: now, interfaceName: "utun4", listenPort: nil, peers: [
            PeerStatistics(
                publicKey: profile.peers[0].publicKey, endpoint: nil, lastHandshake: handshake,
                rxBytes: rx, txBytes: 0, persistentKeepalive: nil,
            ),
        ])
    }

    private func page(
        _ profile: TunnelProfile, at date: Date, report: IOSReportState = .current, statistics: TunnelStatistics?,
    ) -> IOSTunnelPagePresentation {
        IOSTunnelPagePresentation(
            profile: profile, status: active(), activeProfileID: profile.id, userInitiated: true, statistics: statistics,
            protection: ProtectionPolicy(ipv6Policy: .tunnel), device: .iPhone, now: date, report: report,
        )
    }

    @Test func `a clock only update leaves every static group and the status unchanged`() throws {
        let profile = try profile()
        let measured = sample(profile, rx: 10, handshake: now.addingTimeInterval(-18))
        let early = page(profile, at: now, statistics: measured)
        let late = page(profile, at: now.addingTimeInterval(40), statistics: measured)
        func withoutAge(_ page: IOSTunnelPagePresentation) -> [TunnelPageGroup] {
            page.groups.map {
                TunnelPageGroup(id: $0.id, title: $0.title, rows: $0.rows.filter { $0.id != "lastHandshake" }, note: $0.note)
            }
        }
        #expect(withoutAge(early) == withoutAge(late))
        #expect(early.routes == late.routes)
        #expect(early.status == late.status)
        #expect(!early.status.followsClock)
        // The age is the only text that moved, and the page carries the instant the view ages from.
        #expect(early.handshakeAt == now.addingTimeInterval(-18))
        #expect(late.groups.flatMap(\.rows).first { $0.id == "lastHandshake" }?.value == "58 s ago")
    }

    @Test func `an interrupted report ages its detail with the clock and a current one does not`() throws {
        let profile = try profile()
        let interrupted = page(profile, at: now, report: .interrupted(lastReport: now.addingTimeInterval(-5)), statistics: nil)
        #expect(interrupted.status.followsClock)
        let first = IOSTunnelPagePresentation.liveStatus(
            profile: profile, status: active(), activeProfileID: profile.id, userInitiated: true,
            report: .interrupted(lastReport: now.addingTimeInterval(-5)), now: now,
        )
        let later = IOSTunnelPagePresentation.liveStatus(
            profile: profile, status: active(), activeProfileID: profile.id, userInitiated: true,
            report: .interrupted(lastReport: now.addingTimeInterval(-5)), now: now.addingTimeInterval(60),
        )
        #expect(first != later)
        #expect(first == interrupted.status)
    }

    @Test func `a missing sample or handshake stays distinct from zero`() throws {
        let profile = try profile()
        func value(_ page: IOSTunnelPagePresentation, _ id: String) -> String? {
            page.groups.flatMap(\.rows).first { $0.id == id }?.value
        }
        let none = page(profile, at: now, statistics: nil)
        #expect(value(none, "download") == MacStrings.unavailable)
        #expect(value(none, "lastHandshake") == MacStrings.unavailable)
        #expect(none.handshakeAt == nil)
        let zero = page(profile, at: now, statistics: sample(profile, rx: 0, handshake: nil))
        #expect(value(zero, "download") == UIFormat.bytes(0))
        #expect(value(zero, "download") != MacStrings.unavailable)
        #expect(value(zero, "lastHandshake") == TunnelPageRows.noHandshake)
    }

    @Test func `another profile's page never shows the running profile's counters`() throws {
        let running = try profile()
        let other = try profile()
        let shown = IOSTunnelPagePresentation(
            profile: other, status: active(), activeProfileID: running.id, userInitiated: true,
            statistics: sample(running, rx: 5), protection: ProtectionPolicy(ipv6Policy: .tunnel), device: .iPhone, now: now,
        )
        #expect(shown.status.word == MacStrings.inactive)
        #expect(!shown.groups.contains { $0.id == "traffic" })
        #expect(shown.handshakeAt == nil)
    }
}
