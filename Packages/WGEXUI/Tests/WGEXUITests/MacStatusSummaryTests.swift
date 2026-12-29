// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import Foundation
    import Observation
    import Testing
    import WGEXCore
    import WGEXTesting
    import WGEXUI

    private final nonisolated class Touched: @unchecked Sendable { nonisolated(unsafe) var value = false }

    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacStatusSummaryTests {
        private let date = Date(timeIntervalSince1970: 1_800_000_000)
        private let generation = Generation(rawValue: 1)

        private func shell(
            phase: TunnelPhase, protection: ProtectionState, profiles: Int = 2, cutover: CutoverState? = nil,
        ) -> MacShellModel {
            let all = (0 ..< profiles).map { TunnelProfile(name: "Tunnel \($0)") }
            var status = TunnelStatus(phase: phase, protection: protection, transport: nil, health: .idle, recentEvents: [])
            status.activeProfileID = phase == .idle ? nil : all.first?.id
            status.measuredAt = date
            if let cutover { status.cutover = cutover }
            return MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: all, status: status, now: date,
            )
        }

        @Test func `each state maps to its own mark and first line`() {
            let cases: [(TunnelPhase, ProtectionState, MenuBarIconState, String)] = [
                (.active(generation), .protected, .verified, "Status: Active"),
                (.preparing(generation), .unprotected, .pending, "Status: Activating…"),
                (.reasserting(generation, reason: .wake), .unprotected, .reconnecting, "Status: Reconnecting…"),
                (.idle, .unprotected, .idle, "Status: Inactive"),
                (.active(generation), .unprotected, .unprotected, "Status: Not protected"),
                (
                    .failed(.backendUnavailable, blockedByPolicy: true, needsSecrets: false),
                    .blocked,
                    .blocked,
                    "Status: Traffic blocked",
                ),
                (
                    .captiveWindow(generation, expires: date.addingTimeInterval(272)),
                    .captiveWindow(expires: date.addingTimeInterval(272)),
                    .paused,
                    "Status: Unprotected for 4:32",
                ),
                (.active(generation), .unknown, .unknown, "Status: Unknown"),
            ]
            for (phase, protection, icon, title) in cases {
                let summary = MacStatusSummary(model: shell(phase: phase, protection: protection))
                #expect(summary.icon == icon, "\(title)")
                #expect(summary.title == title)
                #expect(summary.toolTip == title)
            }
        }

        @Test func `a report that expires while the menu is built gives one reading`() {
            let profile = TunnelProfile(name: "Home")
            var status = TunnelStatus(
                phase: .active(generation), protection: .protected, transport: nil, health: .idle, recentEvents: [],
            )
            status.activeProfileID = profile.id
            status.measuredAt = date
            status.measuredAtContinuous = 1000
            let model = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: false),
                profiles: [profile], now: date,
            )
            model.receive(status, at: date)
            model.receiveConnection(.connected(daemonBuild: 1))
            // Each reading of the clock is ten seconds later, so the report expires between two readings of the verdict.
            var clock = 990.0
            model.daemonHooks.continuousNow = { clock += 10; return clock }
            let summary = MacStatusSummary(model: model)
            #expect(summary.verdict == .protected)
            #expect(summary.icon == .verified)
            #expect(summary.title == "Status: Active")
            let expired = MacStatusSummary(model: model)
            #expect(expired.verdict == .unknown && expired.icon == .unknown && expired.title == "Status: Unknown")
        }

        @Test func `an old report keeps the unknown mark and shows its age in the line and tooltip`() {
            let model = shell(phase: .active(generation), protection: .protected)
            model.tick(at: date.addingTimeInterval(120))
            model.receiveConnection(.disconnected(lastError: nil))
            model.tick(at: date.addingTimeInterval(120))
            let summary = MacStatusSummary(model: model)
            #expect(summary.icon == .unknown)
            #expect(summary.title == "Status: Unknown, last report 2 min ago")
            #expect(summary.toolTip.hasPrefix(summary.title + "\n"))
            #expect(summary.toolTip.contains("stale"))
        }

        @Test func `the summary follows status and clock changes without reading the profile list`() {
            let model = shell(phase: .active(generation), protection: .protected, profiles: 300)
            let touched = Touched()
            withObservationTracking {
                _ = MacStatusSummary(model: model)
            } onChange: {
                touched.value = true
            }
            // A profile edit does not invalidate what the closed menu shows.
            model.profiles.append(TunnelProfile(name: "Extra"))
            #expect(!touched.value)
            // A status change does.
            var status = model.status
            status.phase = .idle
            status.protection = .unprotected
            model.receive(status, at: date)
            #expect(touched.value)
            #expect(MacStatusSummary(model: model).icon == .idle)
        }

        @Test func `many profiles keep their items across refreshes and selection survives`() throws {
            let model = shell(phase: .active(generation), protection: .protected, profiles: 400)
            let controller = MacTextMenuController(model: model, now: { date }, perform: { _ in })
            controller.menuWillOpen(controller.menu)
            let before = controller.menu.items
            #expect(before.count > 400)
            let target = try #require(before.first { $0.identifier?.rawValue == model.profiles[200].id.uuidString })
            controller.refresh()
            controller.refresh()
            let after = controller.menu.items
            #expect(after.count == before.count)
            for (a, b) in zip(before, after) {
                #expect(a === b)
            }
            #expect(after.first { $0.identifier?.rawValue == model.profiles[200].id.uuidString } === target)
            #expect(Set(after.compactMap { $0.identifier?.rawValue }).count == after.filter { $0.identifier != nil }.count)
            controller.menuDidClose(controller.menu)
        }

        @Test func `the trial line says its deadline counts awake time`() {
            let model = shell(
                phase: .active(generation), protection: .protected,
                cutover: .armed(deadline: date.addingTimeInterval(300)),
            )
            let controller = MacTextMenuController(model: model, now: { date }, perform: { _ in })
            let row = controller.menu.items.first { $0.identifier?.rawValue == "trial" }
            #expect(row?.title.hasPrefix("Cutover trial: confirm by ") == true)
            #expect(row?.title.hasSuffix("(awake time)") == true)
            #expect(row?.toolTip?.contains("sleep pauses the timer") == true)
        }
    }
#endif
