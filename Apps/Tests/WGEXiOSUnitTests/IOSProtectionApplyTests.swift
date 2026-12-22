// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Testing
@testable import WGEX
import WGEXCore
import WGEXNEClient
import WGEXUI

// The fake backend links only into Debug and Lab builds; Release never imports WGEXTesting.
#if DEBUG || WGEX_LAB_BUILD
    import WGEXTesting

    /// The system's saved VPN configurations, in memory: what is written, what is read back, when each connection began.
    private actor SavedSystem {
        private(set) var written: [ProtocolConfiguration] = []
        private(set) var installs = 0
        var saved: [UUID: ProtocolConfiguration] = [:]
        var connected: [UUID: Date] = [:]

        func record(_ profile: TunnelProfile) {
            let configuration = ProtocolConfigurationBuilder.build(profile, platform: .iOS)
            written.append(configuration)
            saved[profile.id] = configuration
        }

        func countInstall() { installs += 1 }
        func set(saved configuration: ProtocolConfiguration, for id: UUID) { saved[id] = configuration }
        func set(connected date: Date, for id: UUID) { connected[id] = date }

        nonisolated var access: SavedConfigurationAccess {
            SavedConfigurationAccess(
                installed: { await self.saved[$0] }, write: { await self.record($0) }, connectedDate: { await self.connected[$0] },
            )
        }
    }

    /// Protection saved while a tunnel runs is what the system will start next, whoever starts it (the kill switch must not
    /// depend on the person tapping Restart now), and the page says so for as long as the running session lacks it.
    @MainActor @Suite(.serialized)
    private struct IOSProtectionApplyTests {
        private struct Rig {
            let model: AppModel
            let fake: FakeTunnelBackend
            let system: SavedSystem
            let runner: Task<Void, Never>
            let home: UUID
        }

        private func rig() async throws -> Rig {
            let (model, fake, runner) = try await TunnelListSupport.rig(["Home"])
            let system = SavedSystem()
            model.applied.access = system.access
            model.installProfile = { _ in await system.countInstall() }
            return try Rig(model: model, fake: fake, system: system, runner: runner, home: #require(model.profiles.first).id)
        }

        private func connect(_ rig: Rig) async throws {
            await rig.model.setTunnel(rig.home, on: true)
            try await TunnelListSupport.until { AppModel.isActive(rig.model.status.phase) }
        }

        private func armed(_ rig: Rig) -> ProtectionPolicy {
            IOSMigrationKillSwitch.armed(rig.model.protection)
        }

        @Test
        func `a kill switch saved while the tunnel runs is written to the system at once and waits for a restart`() async throws {
            let rig = try await rig()
            try await connect(rig)
            #expect(await rig.model.saveProtection(armed(rig), for: rig.home))
            let written = try #require(await rig.system.written.last)
            #expect(written.ios?.includeAllNetworks == true && written.ios?.excludeLocalNetworks == false)
            // The running session is not touched: no install through the backend, no stop, no second start.
            #expect(await rig.system.installs == 0)
            #expect(!rig.fake.calls.contains(.stop(rig.home)))
            #expect(rig.model.protectionRestartID == rig.home)
            await TunnelListSupport.finish(rig.model, rig.runner)
        }

        @Test
        func `the pending restart is derived from the saved change and the connection that is running`() async throws {
            let rig = try await rig()
            try await connect(rig)
            #expect(await rig.model.saveProtection(armed(rig), for: rig.home))
            let model = rig.model
            // A connection that began before the change has not taken it.
            model.applied.sessionStart[rig.home] = Date().addingTimeInterval(-60)
            #expect(model.protectionRestartID == rig.home)
            // It is stored, so a relaunch finds the same answer.
            let stored = try JSONDecoder().decode(ShellPreferences.self, from: JSONEncoder().encode(model.preferenceSnapshot))
            #expect(stored.protectionChangedAt?[rig.home] != nil)
            // A connection that began after the change has it.
            await rig.system.set(connected: Date().addingTimeInterval(60), for: rig.home)
            model.applied.sessionStart[rig.home] = nil
            await model.refreshSessionStart(rig.home)
            #expect(model.protectionRestartID == nil)
            await TunnelListSupport.finish(rig.model, rig.runner)
        }

        @Test
        func `a saved configuration that differs from its profile is written again at launch without restarting anything`() async throws {
            let rig = try await rig()
            let model = rig.model
            try await connect(rig)
            model.profiles[0].protection.killSwitch = true
            let stale = try ProtocolConfigurationBuilder.build(#require(model.profiles.first).withKillSwitch(false), platform: .iOS)
            await rig.system.set(saved: stale, for: rig.home)
            await model.reconcileInstalledConfigurations()
            #expect(await rig.system.written.last?.ios?.includeAllNetworks == true)
            #expect(model.protectionRestartID == rig.home)
            #expect(!rig.fake.calls.contains(.stop(rig.home)))
            // Nothing differs now: nothing is written again.
            let count = await rig.system.written.count
            await model.reconcileInstalledConfigurations()
            #expect(await rig.system.written.count == count)
            await TunnelListSupport.finish(model, rig.runner)
        }

        @Test
        func `a tunnel that disconnects gets its saved configuration checked`() async throws {
            let rig = try await rig()
            let model = rig.model
            try await connect(rig)
            model.profiles[0].protection.killSwitch = true
            await rig.system.set(
                saved: ProtocolConfigurationBuilder.build(model.profiles[0].withKillSwitch(false), platform: .iOS),
                for: rig.home,
            )
            await model.setTunnel(rig.home, on: false)
            try await TunnelListSupport.eventually { await rig.system.written.last?.ios?.includeAllNetworks == true }
            await TunnelListSupport.finish(model, rig.runner)
        }

        @Test
        func `turning on the kill switch restarts the tunnel and waits until it is up again`() async throws {
            let rig = try await rig()
            let model = rig.model
            try await connect(rig)
            #expect(await model.armKillSwitch(armed(rig), for: rig.home))
            #expect(rig.fake.calls.contains(.stop(rig.home)))
            #expect(rig.fake.calls.filter { $0 == .start(rig.home, transport: nil) }.count == 2)
            #expect(AppModel.isActive(model.status.phase))
            #expect(!model.killSwitchRestarting && model.protectionRestartID == nil && model.operationMessage == nil)
            await TunnelListSupport.finish(model, rig.runner)
        }

        @Test
        func `a failed restart still saves the kill switch and says it is on at the next connect`() async throws {
            let rig = try await rig()
            let model = rig.model
            try await connect(rig)
            rig.fake.faults.arm("stop", error: TunnelError.backendUnavailable)
            #expect(await model.armKillSwitch(armed(rig), for: rig.home))
            #expect(await rig.system.written.last?.ios?.includeAllNetworks == true)
            #expect(model.operationMessage == PlatformStrings.killSwitchNextConnect)
            #expect(!model.killSwitchRestarting)
            await TunnelListSupport.finish(model, rig.runner)
        }
    }

    private extension TunnelProfile {
        func withKillSwitch(_ on: Bool) -> TunnelProfile {
            var copy = self
            copy.protection.killSwitch = on
            return copy
        }
    }
#endif
