// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// The kill-switch row on each tunnel's page: its own saved value, plus the applied value on the connected tunnel.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacTunnelPageKillSwitchTests {
        private let date = Date(timeIntervalSince1970: 1_800_000_000)

        private func profile(_ name: String, killSwitch: Bool) -> TunnelProfile {
            var profile = TunnelProfile(name: name)
            profile.protection.killSwitch = killSwitch
            return profile
        }

        /// A model started (as after a relaunch) with `connected` up and the daemon reporting its applied kill switch.
        private func shell(
            _ profiles: [TunnelProfile], connected: TunnelProfile, applied: Bool?, responding: Bool = true, lockdown: Bool? = nil,
        ) -> MacShellModel {
            var report = TunnelStatus(
                phase: .active(Generation(rawValue: 1)), protection: .protected, transport: nil, health: .idle,
                recentEvents: [],
            )
            report.activeProfileID = connected.id
            report.measuredAt = date
            report.serviceResponding = responding
            // A connected tunnel always has the filter applied (`policyEnforcing`), kill switch or not; only `killSwitchActive` says which.
            report.policyEnforcing = true
            report.killSwitchActive = applied
            report.lockdownActive = lockdown
            return MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: profiles, status: report, now: date,
            )
        }

        @Test private func `each tunnel's page shows its own saved kill switch whichever tunnel is connected`() {
            let dns = profile("dns", killSwitch: false)
            let full = profile("full", killSwitch: true)
            for (connected, applied) in [(dns, false), (full, true)] {
                let model = shell([dns, full], connected: connected, applied: applied)
                #expect(model.killSwitchWord(for: dns) == "Off", "connected \(connected.name)")
                #expect(model.killSwitchWord(for: full) == "On", "connected \(connected.name)")
                for (index, expected) in ["Off", "On"].enumerated() {
                    let page = MacTunnelPagePresentation(model: model, profile: model.profiles[index])
                    #expect(page.groups.flatMap(\.rows).first { $0.id == "killSwitch" }?.value == expected)
                }
            }
        }

        @Test private func `the connected tunnel says when the applied kill switch differs from the saved one`() {
            func word(saved: Bool, applied: Bool?, responding: Bool = true, lockdown: Bool? = nil) -> String {
                let one = profile("one", killSwitch: saved)
                return shell([one], connected: one, applied: applied, responding: responding, lockdown: lockdown).killSwitchWord(for: one)
            }
            #expect(word(saved: true, applied: false) == "On after you reconnect")
            #expect(word(saved: false, applied: true) == "Off after you reconnect")
            #expect(word(saved: false, applied: false) == "Off")
            #expect(word(saved: true, applied: true) == "On")
            // An older service does not report the field: nothing extra, the saved value shows.
            #expect(word(saved: true, applied: nil) == "On")
            #expect(word(saved: false, applied: nil) == "Off")
            // A daemon that does not answer says nothing about what is applied: the saved value shows.
            #expect(word(saved: true, applied: false, responding: false) == "On")
            #expect(word(saved: false, applied: true, responding: false) == "Off")
            // The global Lockdown blocks whatever the tunnel says, so a saved Off with Lockdown on reads On, not "after you reconnect".
            #expect(word(saved: false, applied: true, lockdown: true) == "On")
        }

        @Test private func `another tunnel's page never takes the connected tunnel's applied kill switch`() {
            let dns = profile("dns", killSwitch: false)
            let full = profile("full", killSwitch: true)
            let model = shell([dns, full], connected: dns, applied: true)
            #expect(model.killSwitchWord(for: full) == "On")
            #expect(model.killSwitchWord(for: dns) == "Off after you reconnect")
        }
    }
#endif
