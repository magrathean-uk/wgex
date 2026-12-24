// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Observation
import Testing
import WGEXCore
import WGEXTesting
import WGEXUI

@MainActor
internal struct TVModelTests {
    @Test(arguments: [
        TunnelPhase.idle,
        .preparing(Generation(rawValue: 1)),
        .configuring(Generation(rawValue: 1)),
        .active(Generation(rawValue: 1)),
        .reasserting(Generation(rawValue: 1), reason: .wake),
    ])
    internal func `impossible blocking is unknown`(_ phase: TunnelPhase) {
        var status = TunnelStatus.idle; status.phase = phase; status.protection = .blocked
        let view = TVConnectionState.presentation(status)
        #expect(view.verdict == .unknown)
        #expect(view.colour == .unknown)
        #expect(view.secondary.contains("does not match this device"))
    }

    @Test internal func `captive phase and protection are unknown`() {
        var status = TunnelStatus.idle
        status.protection = .captiveWindow(expires: .distantFuture)
        #expect(TVConnectionState.presentation(status).verdict == .unknown)
        status.protection = .protected
        status.phase = .captiveWindow(Generation(rawValue: 2), expires: .distantFuture)
        #expect(TVConnectionState.presentation(status).secondary.contains("does not match this device"))
    }

    @Test internal func `connected unsupported stale and events`() {
        var status = TunnelStatus.idle; status.phase = .active(Generation(rawValue: 1)); status.protection = .unsupported
        #expect(TVConnectionState.presentation(status).primary == "Connected")
        #expect(TVConnectionState.presentation(status, staleness: .stale(since: .distantPast)).verdict == .unknown)
        let event = TunnelEvent(date: .distantPast, kind: .protectionChanged(.blocked), generation: nil)
        #expect(TVConnectionState.events([event]).first?.kind == .protectionChanged(.unknown))
    }

    @Test internal func `both tabs age a report the same way and a build without a tunnel promises nothing`() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        var status = TunnelStatus.idle; status.phase = .active(Generation(rawValue: 1)); status.protection = .unsupported
        let fresh = TVConnectionState.presentation(status, capability: .simulated, sampledAt: now, now: now)
        #expect(fresh.primary == "Connected" && fresh.action == .disconnect)
        let old = TVConnectionState.presentation(status, capability: .simulated, sampledAt: now, now: now.addingTimeInterval(60))
        #expect(old.verdict == .stale && old.action == .checkAgain)
        for sampledAt in [now, nil] {
            let none = TVConnectionState.presentation(status, capability: .unavailable, sampledAt: sampledAt, now: now)
            #expect(none.verdict == .unknown && none.colour == .unknown && none.ring == .none)
            #expect(none.primary == PlatformStrings.tvCannotConnect && none.secondary == PlatformStrings.tvNothingProtected)
        }
        #expect(!TVCapability.unavailable.canUseTunnels && TVCapability.simulated.canUseTunnels)
        #expect(TVCapability.simulated.notice.contains("simulated"))
    }

    @Test internal func `the notices are cut into blocks without losing a line`() {
        let text = (1 ... 40).map { "line \($0)" }.joined(separator: "\n") + "\n\nend\n"
        let blocks = AcknowledgementsText.blocks(of: text)
        #expect(blocks.count == 3)
        #expect(blocks.joined(separator: "\n") == text)
    }

    @Test internal func `defaults and policy`() {
        let settings = TVSettings()
        #expect(settings.alwaysOn && settings.allowLAN)
        let profile = settings.applying(to: TunnelProfile(name: "TV"))
        #expect(profile.onDemand == .always(exceptSSIDs: []))
        #expect(profile.protection.tv.enforceRoutes && profile.protection.tv.allowLAN)
        #expect(profile.protection.dnsPolicy == .tunnelAll)
    }

    @Test internal func `paste routes to review and clears input`() throws {
        let model = TVPasteImportModel()
        model.text = Self.fixture
        model.prepare()
        let review = try #require(model.review)
        #expect(model.text.isEmpty)
        #expect(review.canImport)
        #expect(review.profile.protection.ipv6Policy == .blockOutside)
        #expect(model.review?.profile.effectiveIPv6Policy == .blockOutside)
        #expect(model.review?.diagnostics.filter { $0.code == .ipv6BlockedIPv4Only }.count == 1, "The review says it in one line")
        var accepted = false
        #expect(review.confirm { _, _ in accepted = true })
        #expect(accepted)
        model.clear(); #expect(model.review == nil && model.text.isEmpty)
    }

    @Test internal func `a pasted split IPv4 tunnel leaves IPv6 alone`() throws {
        let model = TVPasteImportModel()
        model.text = Self.fixture.replacingOccurrences(of: "0.0.0.0/0", with: "10.0.0.0/8")
        model.prepare()
        let review = try #require(model.review)
        #expect(review.canImport && !review.profile.isIPv4OnlyFullTunnel)
        #expect(review.profile.protection.ipv6Policy == .tunnel)
        #expect(model.review?.profile.effectiveIPv6Policy != .blockOutside)
    }

    @Test internal func `invalid paste still routes to review`() throws {
        let model = TVPasteImportModel(); model.text = "not a configuration"; model.prepare()
        let review = try #require(model.review)
        #expect(!review.canImport && !review.errors.isEmpty)
        #expect(model.text.isEmpty)
    }

    private static var fixture: String {
        (try? FixtureLoader.repository().text("conf/single-peer-full-tunnel.conf")) ?? ""
    }
}
