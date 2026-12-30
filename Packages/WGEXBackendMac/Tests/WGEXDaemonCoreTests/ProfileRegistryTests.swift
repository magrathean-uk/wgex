// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXProfileStore

@Suite(.timeLimit(.minutes(1)))
private struct ProfileRegistryTests {
    @Test
    func `owner comes from connection revisions replay idempotently and conflicting replays fail`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        let original = harness.profile
        try await harness.registry.installProfile(original, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        await #expect(throws: DaemonFailure.registryNotOwner) {
            try await harness.registry.installProfile(original, expectedRevision: nil, connectionUID: ControllerHarness.uid + 1)
        }
        await #expect(throws: DaemonFailure.registryNotOwner) {
            try await harness.registry.removeProfile(harness.profile.id, purgeSecrets: true, connectionUID: ControllerHarness.uid + 1)
        }
        var changed = harness.profile; changed.name = "Changed"
        await #expect(throws: DaemonFailure.registryRevisionConflict) {
            try await harness.registry.installProfile(changed, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        }
        try await harness.registry.installProfile(changed, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        await #expect(throws: DaemonFailure.registryRevisionConflict) {
            try await harness.registry.installProfile(original, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        }
        let repository = try DirectoryProfileRepository(directory: harness.directory)
        let restarted = ProfileRegistry(repository: repository, secrets: harness.store, bundles: harness.store)
        #expect(try await restarted.profile(changed.id, connectionUID: ControllerHarness.uid).revision == 2)
        #expect(try repository.all().count == 1)
    }

    @Test
    func `profile validation rejects keychain references and malformed profiles`() async throws {
        let harness = try ControllerHarness()
        var profile = harness.profile; profile.secrets.privateKey = .keychain(persistentRef: Data([1]))
        await #expect(throws: DaemonFailure.registryInvalidSecretReference) {
            try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        }
        profile = harness.profile
        profile.original = OriginalText(text: "untrusted imported text", sha256OfOriginal: Data())
        await #expect(throws: DaemonFailure.registryInvalidProfile) {
            try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        }
        #expect(try harness.directory.directory("profiles").filenames().isEmpty)
        profile = harness.profile; profile.peers = []
        await #expect(throws: DaemonFailure.registryInvalidProfile) {
            try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        }
    }

    @Test
    func `a tunnel with no AllowedIPs range on any server is never registered, so wgex up cannot start it`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        var profile = try ControllerHarness.makeProfile()
        profile.peers = profile.peers.map { peer in var empty = peer; empty.allowedIPs = []; return empty }
        await #expect(throws: DaemonFailure.registryInvalidProfile) {
            try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        }
        let fixture = CompositionFixture(harness: harness); try await fixture.connect()
        // `wgex up <id>` sends exactly this request.
        let reply = try await fixture.call(.startIntent(profileID: profile.id, transport: nil, hasSecrets: false))
        #expect(reply == .error(.profileNotFound(profile.id)))
        #expect(await harness.controller.activeProfileID() == nil)
    }

    @Test
    func `registration refuses the reserved legacy mark id before storing anything`() async throws {
        let harness = try ControllerHarness()
        let reserved = harness.profile.importedCopy(id: TunnelProfile.reservedID, macOptions: harness.profile.macOptions)
        #expect(PendingTeardownRecord(profileID: reserved.id, dnsGenerations: []).profileID == nil)
        await #expect(throws: DaemonFailure.registryInvalidProfile) {
            try await harness.registry.installProfile(reserved, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        }
        #expect(try harness.directory.directory("profiles").filenames().isEmpty)
    }

    @Test
    func `an ordinary profile still registers beside the reserved id refusal`() async throws {
        let harness = try ControllerHarness()
        let revision = try await harness.registry.installProfile(
            harness.profile, expectedRevision: nil, connectionUID: ControllerHarness.uid,
        )
        #expect(revision == 1)
        #expect(try await harness.registry.profile(harness.profile.id, connectionUID: ControllerHarness.uid).revision == 1)
    }

    @Test(arguments: [false, true])
    func `removal retires profile before optional secret purge`(purge: Bool) async throws {
        let harness = try ControllerHarness(); try await harness.install(); _ = try await harness.start()
        guard case let .daemonStore(reference) = harness.profile.secrets.privateKey else { Issue.record("Bad fixture"); return }
        let id = SecretID(profileID: harness.profile.id, kind: .privateKey, id: reference)
        try await harness.store.store(ControllerHarness.testKey(), for: id)
        try await harness.registry.removeProfile(harness.profile.id, purgeSecrets: purge, connectionUID: ControllerHarness.uid)
        await #expect(throws: DaemonFailure.registryNotFound) { try await harness.registry.profile(
            harness.profile.id,
            connectionUID: ControllerHarness.uid,
        ) }
        #expect(try await harness.store.exists(id) == !purge)
        if purge {
            await #expect(throws: (any Error).self) { _ = try await harness.store.loadBundle(profileID: harness.profile.id) }
        } else {
            let bundle = try await harness.store.loadBundle(profileID: harness.profile.id); #expect(bundle.count > 32)
        }
    }

    @Test
    func `a crash after profile retirement completes the tombstoned purge on restart`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        let profileID = harness.profile.id
        guard case let .daemonStore(reference) = harness.profile.secrets.privateKey else { Issue.record("Bad fixture"); return }
        let id = SecretID(profileID: profileID, kind: .privateKey, id: reference)
        try await harness.store.store(ControllerHarness.testKey(), for: id)
        try await harness.store.saveBundle(ControllerHarness.bundle().wireBytes(), profileID: profileID)
        #expect(try await harness.store.exists(id))
        #expect(try await harness.store.loadBundle(profileID: profileID).count > 32)
        let repository = try DirectoryProfileRepository(directory: harness.directory)
        try repository.stagePurge(RegisteredProfile(
            registration: DaemonProfile(profile: harness.profile, revision: 1),
            ownerUID: ControllerHarness.uid,
        ))
        try repository.remove(profileID)

        let replacement = try harness.replacementController()
        try await replacement.reconcileAtStartup()
        #expect(try repository.pendingPurges().isEmpty)
        #expect(try repository.all().isEmpty)
        // The startup sweep only knows bundles, so the individual entry goes only if the tombstone was replayed.
        #expect(try await !harness.store.exists(id))
        await #expect(throws: SecretStoreError.notFound) { _ = try await harness.store.loadBundle(profileID: profileID) }
        await replacement.cancelBackgroundWork()
    }

    @Test(arguments: [true, false])
    func `one damaged registration never stops another user's tunnel`(repairCopy: Bool) async throws {
        let harness = try ControllerHarness(); try await harness.install()
        let other = try ControllerHarness.makeProfile()
        let otherUID = ControllerHarness.uid + 1
        try await harness.registry.installProfile(other, expectedRevision: nil, connectionUID: otherUID)
        let files = try harness.directory.directory("profiles")
        for suffix in repairCopy ? [".json"] : [".json", ".repair"] {
            try files.replace(other.id.uuidString + suffix, with: Data("invalid".utf8))
        }
        try files.replace(UUID().uuidString + ".purge", with: Data("invalid".utf8))
        let repository = try DirectoryProfileRepository(directory: harness.directory)
        let found = try repository.registrations(), all = try repository.all()
        #expect(Set(found.readable.map(\.registration.profile.id)) == Set(all.map(\.registration.profile.id)))
        #expect(try found.damaged == repository.damagedRegistrations())
        let controller = try harness.replacementController()
        try await controller.reconcileAtStartup()
        #expect(await controller.status.recoveryFailureReason == nil)
        #expect(try await controller.registry.profileIDs(ownedBy: ControllerHarness.uid) == [harness.profile.id])
        #expect(try await controller.registry.profileIDs(ownedBy: otherUID) == (repairCopy ? [other.id] : []))
        _ = try await controller.start(
            profileID: harness.profile.id, connectionUID: ControllerHarness.uid, secrets: ControllerHarness.bundle(),
        )
        #expect(await controller.status.protection == .protected)
    }

    @Test
    func `a damaged record of the boot tunnel starts from its repair copy`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); _ = try await harness.start()
        let id = harness.profile.id
        try await harness.registry.setStartBeforeLogin(id, enabled: true, connectionUID: ControllerHarness.uid)
        try await harness.journal.mutate(generation: harness.controller.currentGeneration) { $0.intent = nil }
        await harness.controller.cancelBackgroundWork()
        try harness.directory.directory("profiles").replace(id.uuidString + ".json", with: Data("invalid".utf8))
        let replacement = try harness.replacementController()
        try await replacement.reconcileAtStartup()
        #expect(await replacement.status.recoveryFailureReason == nil)
        #expect(await replacement.status.protection == .protected)
        #expect(await replacement.activeProfileID() == id)
        await replacement.cancelBackgroundWork()
    }

    @Test
    func `a damaged registration that still says it starts before login is reported and never skipped`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        let id = harness.profile.id.uuidString
        let left = #"{"ownerUID":501,"startBeforeLoginOverride":true,"registration":{"profile":{"id":"\#(id)"}}}"#
        let files = try harness.directory.directory("profiles")
        for suffix in [".json", ".repair"] {
            try files.replace(id + suffix, with: Data(left.utf8))
        }
        await #expect(throws: DaemonFailure.stateInvalidDocument) { _ = try await harness.registry.bootIntent() }
        let other = try ControllerHarness.makeProfile()
        try await harness.registry.installProfile(other, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        await #expect(throws: DaemonFailure.registryMultipleBootProfiles) {
            try await harness.registry.setStartBeforeLogin(other.id, enabled: true, connectionUID: ControllerHarness.uid)
        }
    }
}
