// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXAppComposition
import WGEXCore
import WGEXProfileStore

/// A tunnel without an address, a server or an AllowedIPs range is a normal saved item (document, keys, journal) that is never
/// installed in the system's VPN configuration until a save completes it.
@MainActor
@Suite(.timeLimit(.minutes(1)))
private struct MobileUnfinishedTunnelTests {
    private func unfinished() throws -> ParsedConfiguration {
        var parsed = try fixture("Draft")
        parsed.profile.interface.addresses = []
        return parsed
    }

    @Test
    func `an unfinished tunnel is saved and listed with its keys, and nothing is installed`() async throws {
        let rig = Rig()
        rig.admitsIncomplete = true
        let parsed = try unfinished()
        let saved = try await rig.launch().save(parsed.profile, secrets: parsed.secrets, previous: nil, manager: rig.manager.adapter)
        #expect(!saved.isComplete)
        #expect(try await rig.stored() == [saved])
        #expect(rig.manager.installs == 0 && rig.manager.installed.isEmpty)
        #expect(rig.keychain.count == 1 + saved.secrets.presharedKeys.count)
        // A relaunch resolves nothing and keeps it listed, with its key present.
        let ready = try #require(await isReady(rig.launch().restore(manager: rig.manager.adapter)))
        #expect(ready.profiles == [saved] && ready.pending.isEmpty && rig.manager.installed.isEmpty)
    }

    @Test(arguments: [MobileProfileRepository.SavePoint.intentWritten, .documentSaved, .installed])
    func `a termination while an unfinished tunnel is saved leaves nothing installed and nothing half saved`(
        point: MobileProfileRepository.SavePoint,
    ) async throws {
        let rig = Rig()
        rig.admitsIncomplete = true
        let parsed = try unfinished()
        await #expect(throws: MobileProfileRepository.SimulatedTermination.self) {
            try await rig.launch(crash: terminate(at: point)).save(
                parsed.profile,
                secrets: parsed.secrets,
                previous: nil,
                manager: rig.manager.adapter,
            )
        }
        let ready = try #require(await isReady(rig.launch().restore(manager: rig.manager.adapter)))
        #expect(ready.pending.isEmpty && rig.manager.installed.isEmpty && rig.manager.installs == 0)
        #expect(ready.profiles.count == (point == .intentWritten ? 0 : 1))
        #expect(rig.keychain.count == (point == .intentWritten ? 0 : 1 + (ready.profiles.first?.secrets.presharedKeys.count ?? 0)))
    }

    @Test
    func `finishing an unfinished tunnel installs it, and it cannot be saved back to unfinished`() async throws {
        let rig = Rig()
        rig.admitsIncomplete = true
        let parsed = try unfinished()
        let saved = try await rig.launch().save(parsed.profile, secrets: parsed.secrets, previous: nil, manager: rig.manager.adapter)
        var finished = saved
        finished.interface.addresses = try [IPAddressRange("10.7.0.2/32")]
        let repository = rig.launch()
        let done = try await repository.saveKeepingKeys(finished, previous: saved, manager: rig.manager.adapter)
        #expect(done.isComplete && rig.manager.installed[done.id] != nil)
        await #expect(throws: MobileProfileRepository.Failure.wouldUnfinish) {
            try await repository.saveKeepingKeys(saved, previous: done, manager: rig.manager.adapter)
        }
        #expect(try await rig.stored() == [done] && rig.manager.installed[done.id]?.isComplete == true)
    }

    @Test
    func `a finishing save that fails leaves no configuration behind for the tunnel that is still unfinished`() async throws {
        let rig = Rig()
        rig.admitsIncomplete = true
        let parsed = try unfinished()
        let saved = try await rig.launch().save(parsed.profile, secrets: parsed.secrets, previous: nil, manager: rig.manager.adapter)
        var finished = saved
        finished.interface.addresses = try [IPAddressRange("10.7.0.2/32")]
        rig.manager.failInstall = true
        rig.manager.leaveManagerOnFailure = true
        await #expect(throws: TunnelError.self) {
            try await rig.launch().saveKeepingKeys(finished, previous: saved, manager: rig.manager.adapter)
        }
        #expect(try await rig.stored() == [saved])
        #expect(rig.manager.installed.isEmpty, "the partly installed configuration is removed, not restored")
    }

    @Test
    func `an unfinished tunnel is deleted with its keys`() async throws {
        let rig = Rig()
        rig.admitsIncomplete = true
        let parsed = try unfinished()
        let saved = try await rig.launch().save(parsed.profile, secrets: parsed.secrets, previous: nil, manager: rig.manager.adapter)
        try await rig.launch().delete(saved, manager: rig.manager.adapter)
        #expect(try await rig.stored().isEmpty && rig.keychain.count == 0)
    }
}
