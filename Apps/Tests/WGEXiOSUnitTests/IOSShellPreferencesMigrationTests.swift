// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import SwiftUI
import Synchronization
import Testing
@testable import WGEX
import WGEXCore
import WGEXProfileStore
import WGEXUI

// The fake backend links only into Debug and Lab builds; Release never imports WGEXTesting.
#if DEBUG || WGEX_LAB_BUILD
    import WGEXNEClient
    import WGEXTesting

    /// The app-wide on-demand policy of an earlier `ios-shell.json` moves onto the profile it was applied to (M06-T06).
    @MainActor @Suite(.serialized)
    private struct IOSPreferencesMigrationTests {
        /// The preferences file as earlier versions wrote it, with the global on-demand policy.
        private struct LegacyShellPreferences: Codable {
            var onboardingComplete: Bool
            var profileOrder: [UUID]
            var protection: ProtectionPolicy
            var onDemand: OnDemandPolicy
            var automaticFailover: Bool
        }

        /// Two stored profiles, Office selected, and the status loop stopped; the container is kept for the relaunch.
        private func seed() async throws -> (container: URL, home: UUID, office: UUID) {
            let (model, _, runner) = try await TunnelListSupport.rig(["Home", "Office"])
            let home = model.profiles[0].id, office = model.profiles[1].id
            for var profile in model.profiles {
                profile.onDemand = .always(exceptSSIDs: [])
                try await model.store.save(profile)
                model.replaceProfile(profile)
            }
            model.selectedProfileID = office
            await model.savePreferences()
            runner.cancel()
            await runner.value
            return (model.container, home, office)
        }

        private func writeLegacy(_ legacy: LegacyShellPreferences, to container: URL) throws {
            try JSONEncoder().encode(legacy).write(to: shellURL(container), options: .atomic)
        }

        private func shellURL(_ container: URL) -> URL {
            container.appendingPathComponent("ios-shell.json")
        }

        private func shellKeys(_ container: URL) throws -> Set<String> {
            let object = try JSONSerialization.jsonObject(with: Data(contentsOf: shellURL(container)))
            return try Set(#require(object as? [String: Any]).keys)
        }

        private func shellObject(_ container: URL) throws -> [String: Any] {
            let object = try JSONSerialization.jsonObject(with: Data(contentsOf: shellURL(container)))
            return try #require(object as? [String: Any])
        }

        /// A fresh launch on the same container, loaded; `install` replaces the backend's install before the launch.
        private func launch(
            _ container: URL, count: Int, install: (@Sendable (TunnelProfile) async throws -> Void)? = nil,
        ) async throws -> (AppModel, Task<Void, Never>) {
            let model = AppModel(arguments: ["-WGEXFakeBackend"], simulator: true, container: container)
            if let install {
                model.installProfile = install
            }
            let runner = Task { await model.run() }
            try await TunnelListSupport.until { model.profiles.count == count && !model.statusHistory.isEmpty }
            return (model, runner)
        }

        private func stop(_ runner: Task<Void, Never>) async {
            runner.cancel()
            await runner.value
        }

        @Test
        func `an old global policy moves onto the profile it was applied to and the file still loads`() async throws {
            let (container, home, office) = try await seed()
            defer { try? FileManager.default.removeItem(at: container) }
            let legacy = OnDemandPolicy.wifiOnly(exceptSSIDs: ["Cafe"])
            try writeLegacy(LegacyShellPreferences(
                onboardingComplete: true, profileOrder: [office, home], protection: ProtectionPolicy(ipv6Policy: .tunnel),
                onDemand: legacy, automaticFailover: false,
            ), to: container)

            let (model, runner) = try await launch(container, count: 2)
            try await TunnelListSupport.until { (try? shellKeys(container).contains("onDemand")) == false }
            #expect(model.profiles.map(\.id) == [office, home])
            #expect(model.selectedProfileID == office)
            #expect(model.onboardingComplete)
            #expect(model.profiles.first { $0.id == office }?.onDemand == legacy)
            #expect(model.profiles.first { $0.id == home }?.onDemand == .always(exceptSSIDs: []))
            #expect(model.operationMessage == nil)
            let stored = try await ProfileStore(container: container).list()
            #expect(stored.first { $0.id == office }?.onDemand == legacy)
            #expect(stored.first { $0.id == home }?.onDemand == .always(exceptSSIDs: []))
            #expect(try shellKeys(container) == ["onboardingComplete", "profileOrder", "protection", "automaticFailover"])
            await stop(runner)

            // A second launch reads the migrated file and keeps the per-tunnel policy.
            let (again, againRunner) = try await launch(container, count: 2)
            #expect(again.profiles.first { $0.id == office }?.onDemand == legacy)
            #expect(again.profiles.map(\.id) == [office, home])
            #expect(again.onboardingComplete)
            await stop(againRunner)
        }

        @Test
        func `a migration that cannot store keeps the old file for the next launch`() async throws {
            let (container, home, office) = try await seed()
            defer { try? FileManager.default.removeItem(at: container) }
            let legacy = OnDemandPolicy.off
            try writeLegacy(LegacyShellPreferences(
                onboardingComplete: true, profileOrder: [home, office], protection: ProtectionPolicy(ipv6Policy: .tunnel),
                onDemand: legacy, automaticFailover: true,
            ), to: container)
            let locked = try writableDirectories(container)
            for url in locked {
                try FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: url.path)
            }
            let (model, runner) = try await launch(container, count: 2)
            try await TunnelListSupport.until { model.operationMessage != nil }
            #expect(model.profiles.map(\.id) == [home, office])
            #expect(try shellKeys(container).contains("onDemand"))
            await stop(runner)
            for url in locked {
                try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
            }

            // The retry on the next launch completes the move.
            let (retry, retryRunner) = try await launch(container, count: 2)
            try await TunnelListSupport.until { (try? shellKeys(container).contains("onDemand")) == false }
            #expect(retry.profiles.first { $0.id == office }?.onDemand == legacy)
            #expect(try await ProfileStore(container: container).list().first { $0.id == office }?.onDemand == legacy)
            await stop(retryRunner)
        }

        @Test
        func `a failed install keeps the old policy pending until a relaunch installs it on the same tunnel`() async throws {
            let (container, home, office) = try await seed()
            defer { try? FileManager.default.removeItem(at: container) }
            let legacy = OnDemandPolicy.wifiOnly(exceptSSIDs: ["Cafe"])
            try writeLegacy(LegacyShellPreferences(
                onboardingComplete: true, profileOrder: [home, office], protection: ProtectionPolicy(ipv6Policy: .tunnel),
                onDemand: legacy, automaticFailover: true,
            ), to: container)
            let attempts = Mutex([UUID]())
            let (failing, failingRunner) = try await launch(container, count: 2) { profile in
                attempts.withLock { $0.append(profile.id) }
                throw TunnelError.backendUnavailable
            }
            try await TunnelListSupport.until { failing.operationMessage != nil }
            #expect(attempts.withLock { $0 } == [office])
            #expect(failing.operationMessage == AppModel.migrationFailedMessage)
            // The profile already carries the policy, yet it stays pending, with its tunnel, across preference saves.
            #expect(failing.profiles.first { $0.id == office }?.onDemand == legacy)
            failing.selectedProfileID = home
            await failing.savePreferences()
            var object = try shellObject(container)
            #expect(object["onDemand"] != nil)
            #expect(object["onDemandProfile"] as? String == office.uuidString)
            await stop(failingRunner)

            // The relaunch installs the tunnel it was applied to, not the one now selected, and the pending state clears.
            let (retry, retryRunner) = try await launch(container, count: 2)
            let fake = try #require(retry.backend as? FakeTunnelBackend)
            try await TunnelListSupport.until { (try? shellKeys(container).contains("onDemand")) == false }
            #expect(retry.selectedProfileID == home)
            #expect(fake.calls.contains(.install(office)))
            #expect(!fake.calls.contains(.install(home)))
            #expect(retry.operationMessage == nil)
            #expect(retry.pendingLegacyOnDemand == nil)
            #expect(retry.profiles.first { $0.id == office }?.onDemand == legacy)
            #expect(retry.profiles.first { $0.id == home }?.onDemand == .always(exceptSSIDs: []))
            object = try shellObject(container)
            #expect(object["onDemand"] == nil && object["onDemandProfile"] == nil)
            await stop(retryRunner)

            // A third launch has nothing left to move.
            let (settled, settledRunner) = try await launch(container, count: 2)
            let settledFake = try #require(settled.backend as? FakeTunnelBackend)
            #expect(!settledFake.calls.contains(.install(office)))
            await stop(settledRunner)
        }

        @Test
        func `a legacy policy whose profile is gone is dropped and the rest still loads`() async throws {
            let (container, home, office) = try await seed()
            defer { try? FileManager.default.removeItem(at: container) }
            // Every profile is deleted, so the old policy has no profile to move onto.
            let (model, runner) = try await launch(container, count: 2)
            await model.deleteProfiles(at: IndexSet([0, 1]))
            #expect(model.profiles.isEmpty)
            await stop(runner)
            try writeLegacy(LegacyShellPreferences(
                onboardingComplete: true, profileOrder: [home, office], protection: ProtectionPolicy(ipv6Policy: .tunnel),
                onDemand: .cellularOnly, automaticFailover: true,
            ), to: container)
            let (empty, emptyRunner) = try await launch(container, count: 0)
            try await TunnelListSupport.until { (try? shellKeys(container).contains("onDemand")) == false }
            #expect(empty.onboardingComplete)
            #expect(empty.operationMessage == nil)
            await stop(emptyRunner)
        }

        /// The container and every directory under it, so neither the store nor the preferences file can be written.
        private func writableDirectories(_ container: URL) throws -> [URL] {
            var result = [container]
            let enumerator = FileManager.default.enumerator(at: container, includingPropertiesForKeys: [.isDirectoryKey])
            while let url = enumerator?.nextObject() as? URL {
                if try url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory == true {
                    result.append(url)
                }
            }
            return result
        }
    }
#endif
