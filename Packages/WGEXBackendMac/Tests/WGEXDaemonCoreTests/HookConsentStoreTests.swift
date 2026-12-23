// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// The store the daemon keeps on disk and the one most tests use: both have to answer alike.
package enum ConsentStoreKind: CaseIterable, Sendable {
    case memory, directory

    /// A store of this kind; the one on disk keeps its files below `parent`, which must outlive it.
    package func make(in parent: URL) throws -> any HookConsentStoring {
        switch self {
        case .memory: return InMemoryHookConsentStore()
        case .directory: return try DirectoryHookConsentStore(directory: StateDirectory(root: parent.appendingPathComponent("state")))
        }
    }
}

/// A state directory below a temporary folder that goes with the test.
private final class ConsentFolder: Sendable {
    let parent: URL
    init() throws {
        parent = try StateDirectory.temporaryRoot().appendingPathComponent("wgex-consent-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
    }

    deinit { try? FileManager.default.removeItem(at: parent) }

    /// The production store. Each call opens the same folder again, as a restarted daemon does.
    func store() throws -> any HookConsentStoring {
        try ConsentStoreKind.directory.make(in: parent)
    }

    func files() throws -> StateDirectory {
        try StateDirectory(root: parent.appendingPathComponent("state")).directory("hooks")
    }
}

/// An approval lets commands run as root, so it must read back exactly, and go when the tunnel or the app goes.
@Suite(.timeLimit(.minutes(1)))
private struct HookConsentStoreTests {
    private static func profile(_ phase: HookPhase, _ text: String) -> TunnelProfile {
        var profile = TunnelProfile(name: "Hooks")
        profile.hooks = [HookLine(phase: phase, text: text, classification: HookClassification(category: .notConvertible))]
        return profile
    }

    @Test(arguments: ConsentStoreKind.allCases)
    func `approvals read back, are replaced and are removed one by one or all together`(kind: ConsentStoreKind) throws {
        let folder = try ConsentFolder()
        defer { withExtendedLifetime(folder) {} }
        let store = try kind.make(in: folder.parent)
        var first = Self.profile(.postUp, "echo one")
        let second = Self.profile(.postUp, "echo two")
        for subject in [first, second] {
            #expect(try store.load(subject.id) == nil)
            try store.save(#require(HookConsentRecord(profile: subject)))
            #expect(try store.load(subject.id) == HookConsentRecord(profile: subject))
        }
        first.hooks = Self.profile(.preUp, "echo three").hooks
        try store.save(#require(HookConsentRecord(profile: first)))
        #expect(try store.load(first.id) == HookConsentRecord(profile: first))
        try store.remove(first.id)
        try store.remove(first.id) // Nothing to remove is not a failure.
        #expect(try store.load(first.id) == nil)
        #expect(try store.load(second.id) != nil)
        try store.save(#require(HookConsentRecord(profile: first)))
        try store.removeAll()
        #expect(try store.load(first.id) == nil)
        #expect(try store.load(second.id) == nil)
    }

    @Test
    func `a stored approval outlives the process and a removed one does not come back`() throws {
        let folder = try ConsentFolder(), subject = Self.profile(.postUp, "echo one")
        try folder.store().save(#require(HookConsentRecord(profile: subject)))
        #expect(try folder.store().load(subject.id) == HookConsentRecord(profile: subject))
        try folder.store().remove(subject.id)
        #expect(try folder.store().load(subject.id) == nil)
        #expect(try folder.files().filenames().isEmpty)
    }

    /// One tunnel's approval under another tunnel's name, or a damaged file, never counts as consent.
    @Test
    func `an approval file that is damaged or belongs to another tunnel runs nothing`() async throws {
        let folder = try ConsentFolder()
        defer { withExtendedLifetime(folder) {} }
        let subject = Self.profile(.postUp, "echo one"), store = try folder.store()
        var foreign = try #require(HookConsentRecord(profile: subject))
        foreign.profileID = UUID()
        for data in try [JSONEncoder().encode(foreign), Data("not a record".utf8)] {
            try folder.files().replace(subject.id.uuidString.lowercased() + ".json", with: data)
            #expect(throws: (any Error).self) { _ = try store.load(subject.id) }
            let outcome = await HookService(store: store).run(
                .postUp, profile: subject, interface: "utun1", budget: HookBudget(.seconds(30)),
            )
            #expect(outcome == .refused)
        }
    }

    @Test(arguments: [false, true])
    func `removing a tunnel removes its stored approval, uninstalling removes them all`(uninstall: Bool) async throws {
        let folder = try ConsentFolder(), store = try folder.store()
        let harness = try ControllerHarness(hookLines: Self.profile(.preUp, "echo %i").hooks, hooks: { _ in HookService(store: store) })
        try await harness.install()
        let id = harness.profile.id, hash = try #require(harness.profile.hooksConsentHash)
        _ = try await harness.controller.setHooksConsent(id, hash: hash, uid: ControllerHarness.uid)
        let other = Self.profile(.postUp, "echo other")
        try store.save(#require(HookConsentRecord(profile: other)))
        #expect(try folder.store().load(id)?.hash == hash)
        let context = DaemonRequestContext(
            peer: VerifiedPeerIdentity(uid: ControllerHarness.uid, pid: 7, auditSessionID: 10, codeSigningVerdict: .requirementSatisfied),
            visibleProfileIDs: [id], clientBuild: 1,
        )
        let removal: Request = uninstall ? .uninstall(purgeState: false) : .removeProfile(id, purgeSecrets: false)
        #expect(await harness.controller.handle(removal, context: context, secrets: nil) == .ok)
        #expect(try folder.store().load(id) == nil)
        let kept = try folder.store().load(other.id) != nil
        #expect(kept == !uninstall)
    }
}
