// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Testing
@testable import WGEX
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI

/// A valid file without an address, a server or an AllowedIPs range is added as a tunnel to finish: listed, never connected,
/// never installed in the system, kept across a relaunch, and installed by the editor save that completes it. The rig is
/// `IOSProtectionApplyTests`': the real composition over one fake system.
internal extension IOSProtectionApplyTests {
    private func unfinishedFile() throws -> Data {
        try Data(TunnelListSupport.configuration().replacingOccurrences(of: "Address = 192.0.2.2/32\n", with: "").utf8)
    }

    /// A launched app with nothing saved, and one unfinished file added with "Add and Connect" asked for.
    private func addedUnfinished() async throws -> (Rig, TunnelProfile) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-unfinished-\(UUID().uuidString)", isDirectory: true)
        let system = FakeVPNSystem(), keychain = FakeKeychain()
        let (model, runner) = try await launch(root, system, keychain)
        try model.importFile(unfinishedFile(), name: "Draft", isArchive: false)
        let review = try #require(model.review)
        #expect(review.needsFinishing && review.canImport && review.errors.isEmpty)
        #expect(review.confirm { profile, secrets in try model.importReviewed(profile, secrets: secrets, connect: true) })
        try await TunnelListSupport.until { model.profiles.count == 1 && !model.isBusy }
        let saved = try #require(model.profiles.first)
        return (Rig(model: model, system: system, keychain: keychain, root: root, runner: runner, home: saved.id), saved)
    }

    @Test
    func `an unfinished file is added and never connected, and the system holds no configuration for it`() async throws {
        let (rig, saved) = try await addedUnfinished()
        #expect(!saved.isComplete && saved.onDemand == .off)
        #expect(rig.model.importOutcome == nil, "Add and Connect was refused: there is nothing to start")
        #expect(await rig.system.stored.isEmpty && !AppModel.isActive(rig.model.status.phase))
        // The switch is refused with the reason, and nothing is started or installed.
        await rig.model.setTunnel(saved.id, on: true)
        #expect(rig.model.operationMessage == PlatformStrings.needsFinishingReason(for: saved))
        #expect(await rig.system.stored.isEmpty && !rig.model.isTunnelOn(saved.id))
        await rig.finish()
    }

    @Test
    func `an unfinished tunnel is a normal saved item after a relaunch and finishing it installs it`() async throws {
        let (rig, saved) = try await addedUnfinished()
        rig.runner.cancel()
        let (second, runner) = try await launch(rig.root, rig.system, rig.keychain)
        #expect(second.profiles.map(\.id) == [saved.id] && second.profilesUnavailable == nil && second.operationMessage == nil)
        #expect(await rig.system.stored.isEmpty && !second.keysMissing.contains(saved.id))
        // The editor finishes it with an address; the save is what installs it.
        await second.openEditor(saved)
        let editor = try #require(second.editor)
        #expect(editor.incompleteAllowed)
        editor.draft.addresses = "192.0.2.2/32"
        let profile = try editor.validatedProfile()
        try await second.saveEditor(profile, secrets: editor.makeSecrets())
        #expect(second.profiles.first?.isComplete == true)
        #expect(await rig.system.stored.map(\.configuration.profileID) == [saved.id])
        runner.cancel()
        await runner.value
        await rig.finish()
    }

    @Test
    func `an unfinished tunnel can be deleted, with nothing to remove from the system`() async throws {
        let (rig, saved) = try await addedUnfinished()
        await rig.model.deleteProfile(saved.id)
        try await TunnelListSupport.until { rig.model.profiles.isEmpty }
        #expect(try await rig.model.store.list().isEmpty && rig.keychain.count == 0)
        await rig.finish()
    }

    @Test
    func `protection is saved on a tunnel to finish and arms only once it is finished`() async throws {
        let (rig, saved) = try await addedUnfinished()
        var policy = saved.protection
        policy.alwaysOnLockdown = true
        #expect(await rig.model.saveProtection(policy, for: saved.id))
        #expect(rig.model.operationMessage == nil && rig.model.pendingOnDemandActivation.isEmpty)
        #expect(await rig.system.stored.isEmpty)
        let listed = try #require(rig.model.profiles.first)
        await rig.model.openEditor(listed)
        let editor = try #require(rig.model.editor)
        editor.draft.addresses = "192.0.2.2/32"
        let profile = try editor.validatedProfile()
        try await rig.model.saveEditor(profile, secrets: editor.makeSecrets())
        #expect(await rig.system.saved(saved.id)?.isOnDemandEnabled == true, "The finishing save arms what was chosen")
        await rig.finish()
    }
}
