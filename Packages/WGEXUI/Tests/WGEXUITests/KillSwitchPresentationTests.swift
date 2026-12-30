// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXUI

/// S7: iPhone and iPad pages show the flags NetworkExtension really runs with, not the stored ones.
private struct IOSEffectiveFlagsTests {
    /// The protection rows of the tunnel page itself.
    private func value(_ row: String, _ policy: ProtectionPolicy) -> String? {
        IOSTunnelPagePresentation(
            profile: TunnelProfile(name: "Home"), status: .idle, activeProfileID: nil, userInitiated: true, statistics: nil,
            protection: policy, device: .iPhone,
        ).groups.first { $0.id == "protection" }?.rows.first { $0.id == row }?.value
    }

    @Test
    func `a kill switch shows Force all traffic on and the local network blocked`() {
        var policy = ProtectionPolicy(ipv6Policy: .tunnel, killSwitch: true)
        // Stored flags say the opposite: Force all traffic off, local network allowed.
        policy.ios.includeAllNetworks = false
        policy.ios.excludeLocalNetworks = true
        #expect(value("forceAllTraffic", policy) == MacStrings.killSwitchOn)
        #expect(value("localNetwork", policy) == MacStrings.localNetworkNotAllowed)
    }

    @Test
    func `without a kill switch the stored flags are shown unchanged`() {
        let policy = ProtectionPolicy(ipv6Policy: .tunnel)
        #expect(value("forceAllTraffic", policy) == MacStrings.off)
        #expect(value("localNetwork", policy) == MacStrings.localNetworkAllowed)
    }
}

#if os(macOS)
    import SwiftUI
    import WGEXTesting

    private actor SentSettings {
        private(set) var last: MacGlobalSettings?
        func record(_ settings: MacGlobalSettings) { last = settings }
    }

    /// S1: the daemon's acknowledged Lockdown, reported in its status, is what the app's settings cache holds.
    @MainActor
    private struct LockdownCacheTests {
        private nonisolated static let date = Date(timeIntervalSince1970: 1_800_000_000)

        private func shell() -> MacShellModel {
            MacShellModel(
                dependencies: MacShellDependencies(
                    backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true, operations: MacShellOperations(),
                ),
                profiles: [TunnelProfile(name: "Fixture")], status: .idle, now: Self.date,
            )
        }

        @Test
        func `a measured status that reports Lockdown updates the cache, so other settings never send a stale false`() {
            let model = shell()
            #expect(model.preferences.global.lockdown == false)
            var status = TunnelStatus.idle
            status.measuredAt = Self.date
            status.lockdownActive = true
            model.receive(status, at: Self.date)
            #expect(model.preferences.global.lockdown)
            status.lockdownActive = false
            model.receive(status, at: Self.date)
            #expect(model.preferences.global.lockdown == false)
        }

        @Test
        func `only a measured status from an available report may clear the cache`() {
            let model = shell()
            model.preferences.global.lockdown = true
            var status = TunnelStatus.idle
            status.lockdownActive = false
            model.receive(status, at: Self.date)
            #expect(model.preferences.global.lockdown, "unmeasured")
            status.measuredAt = Self.date
            status.reportingUnavailable = true
            model.receive(status, at: Self.date)
            #expect(model.preferences.global.lockdown, "reporting unavailable")
            status.reportingUnavailable = false
            model.receive(status, at: Self.date)
            #expect(model.preferences.global.lockdown == false)
        }

        /// N2: a new app against a daemon that predates the field gets no `lockdownActive` key. That is "unknown", never
        /// "off": the cache keeps Lockdown, and the next settings change sends it back unchanged.
        @Test
        func `a status without the lockdownActive key leaves the cache alone and a later settings change keeps Lockdown`() async throws {
            let sent = SentSettings()
            let model = MacShellModel(
                dependencies: MacShellDependencies(
                    backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true,
                    operations: MacShellOperations(setGlobalSettings: { settings in await sent.record(settings); return settings }),
                ),
                profiles: [TunnelProfile(name: "Fixture")], status: .idle, now: Self.date,
            )
            var known = TunnelStatus.idle
            known.measuredAt = Self.date
            known.lockdownActive = true
            model.receive(known, at: Self.date)
            #expect(model.preferences.global.lockdown)
            // The old daemon's JSON: the same status with the key removed.
            let encoded = try JSONEncoder().encode(known)
            var object = try #require(try JSONSerialization.jsonObject(with: encoded) as? [String: Any])
            #expect(object.removeValue(forKey: "lockdownActive") != nil)
            let old = try JSONDecoder().decode(TunnelStatus.self, from: JSONSerialization.data(withJSONObject: object))
            #expect(old.lockdownActive == nil)
            #expect(old.measuredAt != nil)
            model.receive(old, at: Self.date)
            #expect(model.preferences.global.lockdown)
            // An unrelated global change builds its proposal from the cache.
            model.globalSetting(\.notifications).wrappedValue = false
            for _ in 0 ..< 500 where await sent.last == nil { try await Task.sleep(for: .milliseconds(10)) }
            let proposal = try #require(await sent.last)
            #expect(proposal.lockdown)
            #expect(proposal.notifications == false)
        }
    }
#endif
