// SPDX-License-Identifier: MIT
import CryptoKit
import Darwin
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol
import WGEXProfileStore

@Suite(.timeLimit(.minutes(1)))
private struct StateStorageTests {
    @Test
    func `state directory refuses symlinks unsafe modes wrong owners and traversal`() throws {
        let harness = try ControllerHarness()
        let root = harness.root
        let file = root.appendingPathComponent("item")
        try harness.directory.replace("item", with: Data([1]))
        #expect(chmod(file.path, 0o644) == 0)
        #expect(throws: DaemonFailure.stateUnsafeMetadata) { _ = try harness.directory.read("item") }
        #expect(chmod(file.path, 0o600) == 0)
        #expect(throws: DaemonFailure.stateUnsafeMetadata) { _ = try StateDirectory(root: root, ownerUID: geteuid() + 1) }
        #expect(throws: DaemonFailure.stateUnsafePath) { _ = try harness.directory.read("../item") }
        #expect(throws: DaemonFailure.stateUnsafePath) { _ = try harness.directory.directory("a/b") }
        let link = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        #expect(throws: DaemonFailure.stateUnsafePath) { _ = try harness.directory.read("link") }
        #expect(throws: DaemonFailure.stateUnsafePath) { try harness.directory.replace("link", with: Data([2])) }
        #expect(throws: DaemonFailure.stateUnsafePath) { try harness.directory.append("link", with: Data([2]), durable: true) }
        #expect(throws: DaemonFailure.stateUnsafePath) { try harness.directory.truncate("link", to: 0, durable: true) }
        let dirLink = root.appendingPathComponent("dirlink")
        try FileManager.default.createSymbolicLink(at: dirLink, withDestinationURL: root)
        #expect(throws: DaemonFailure.stateUnsafePath) { _ = try StateDirectory(root: dirLink) }
        #expect(throws: DaemonFailure.stateUnsafePath) { _ = try harness.directory.directory("dirlink") }
        try FileManager.default.linkItem(at: file, to: root.appendingPathComponent("hardlink"))
        #expect(throws: DaemonFailure.stateUnsafeMetadata) { _ = try harness.directory.read("item") }
        #expect(throws: DaemonFailure.stateUnsafeMetadata) { try harness.directory.append("item", with: Data([2]), durable: true) }
        #expect(throws: DaemonFailure.stateUnsafeMetadata) { try harness.directory.truncate("item", to: 0, durable: true) }
    }

    @Test
    func `interruption before rename preserves old file and removes temporary file`() throws {
        let harness = try ControllerHarness()
        try harness.directory.replace("state", with: Data([1, 2]))
        #expect(throws: HostTestError.self) {
            try harness.directory.replace("state", with: Data([3, 4]), beforeRename: { throw HostTestError.injected })
        }
        #expect(try harness.directory.read("state") == Data([1, 2]))
        #expect(try !harness.directory.filenames().contains { $0.hasPrefix(".write-") })
        try harness.directory.replace("state", with: Data([5]))
        #expect(try harness.directory.read("state") == Data([5]))
    }

    @Test
    func `descriptor remains rooted when the pathname is replaced`() throws {
        let harness = try ControllerHarness()
        let child = try harness.directory.directory("child")
        try child.replace("state", with: Data([1]))
        try FileManager.default.moveItem(at: harness.root.appendingPathComponent("child"), to: harness.root.appendingPathComponent("moved"))
        try FileManager.default.createSymbolicLink(at: harness.root.appendingPathComponent("child"), withDestinationURL: harness.root)
        try child.replace("state", with: Data([2]))
        #expect(try child.read("state") == Data([2]))
        #expect(try harness.directory.read("state") == nil)
    }

    @Test
    func `wrapped secrets round trip replace atomically and reject tampering and wrong keys`() async throws {
        let harness = try ControllerHarness()
        let id = SecretID(profileID: harness.profile.id, kind: .privateKey)
        let original = try ControllerHarness.testKey()
        try await harness.store.store(SecretBytes(parsing: original), for: id)
        let loaded = try await harness.store.load(id)
        let equal = loaded.constantTimeEquals(original); #expect(equal)
        await #expect(throws: SecretStoreError.duplicate) { try await harness.store.store(ControllerHarness.testKey(), for: id) }
        let wrong = try DaemonSecretStore(
            directory: harness.directory,
            keyProvider: InMemoryDaemonKeyProvider(key: SecretBytes(zeroedCount: 32)),
        )
        await #expect(throws: SecretStoreError.unavailable) { _ = try await wrong.load(id) }
        try await harness.store.replace(id, with: SecretBytes(zeroedCount: 32))
        let replaced = try await harness.store.load(id)
        let changed = !replaced.constantTimeEquals(original); #expect(changed)
        let secrets = try harness.directory.directory("secrets")
        let name = try #require(try secrets.filenames().first { $0.hasSuffix(".blob") })
        var encrypted = try #require(try secrets.read(name))
        encrypted[encrypted.count - 1] ^= 1
        try secrets.replace(name, with: encrypted)
        await #expect(throws: SecretStoreError.unavailable) { _ = try await harness.store.load(id) }
        try await harness.store.delete(id)
        #expect(try await !harness.store.exists(id))
    }

    @Test
    func `minimum build floor rejects rollback and survives restart`() throws {
        let harness = try ControllerHarness()
        let floor = MinimumBuildFloor(directory: harness.directory)
        try floor.admit(build: 20); try floor.admit(build: 20)
        #expect(throws: DaemonFailure.floorDowngradeDetected) { try floor.admit(build: 19) }
        #expect(try MinimumBuildFloor(directory: harness.directory).read() == 20)
        try floor.admit(build: 21)
        #expect(try floor.read() == 21)
        try harness.directory.replace("min-build", with: Data("broken".utf8))
        #expect(throws: DaemonFailure.stateInvalidDocument) { try floor.admit(build: 99) }
    }

    @Test
    func `a damaged checkpoint is set aside and Lockdown stands in for what it said`() throws {
        let harness = try ControllerHarness()
        let damaged = Data("not a journal".utf8)
        try harness.directory.replace("journal.json", with: damaged)
        #expect(throws: (any Error).self) { _ = try DaemonJournal(directory: harness.directory) }
        let journal = try DaemonJournal(directory: harness.directory, repairingDamage: true)
        #expect(journal.replacedDamagedFiles)
        var expected = DaemonJournalDocument(); expected.settings.lockdown = true
        #expect(journal.snapshot() == expected)
        #expect(try harness.directory.read("journal.json.damaged") == damaged)
        // Durable, usable and not repaired twice.
        let generation = try journal.allocate(intent: nil)
        let reopened = try DaemonJournal(directory: harness.directory, repairingDamage: true)
        #expect(!reopened.replacedDamagedFiles)
        #expect(reopened.snapshot().settings.lockdown && reopened.snapshot().generation == generation)
    }

    @Test
    func `a damaged log keeps the checkpoint it extends and turns Lockdown on`() throws {
        let harness = try ControllerHarness()
        let intent = TunnelIntent(profileID: harness.profile.id, ownerUID: 501)
        let generation = try harness.journal.allocate(intent: intent)
        try harness.journal.mutate(generation: generation) { $0.settings.captiveWindowSeconds = 60 }
        var log = try #require(try harness.directory.read("journal.log"))
        try #require(!log.isEmpty)
        log[log.count - 1] ^= 1
        try harness.directory.replace("journal.log", with: log)
        #expect(throws: DaemonFailure.stateInvalidDocument) { _ = try DaemonJournal(directory: harness.directory) }
        let journal = try DaemonJournal(directory: harness.directory, repairingDamage: true)
        #expect(journal.replacedDamagedFiles)
        #expect(journal.snapshot().intent == intent && journal.snapshot().generation == generation)
        #expect(journal.snapshot().settings.lockdown)
        #expect(try harness.directory.read("journal.log.damaged") == log)
        #expect(try DaemonJournal(directory: harness.directory).snapshot() == journal.snapshot())
    }

    /// A trial is armed only while Lockdown is off, and every change of it is in the checkpoint, so nothing about Lockdown is
    /// unknown then: the next start undoes the trial and leaves traffic open.
    @Test(arguments: [true, false])
    func `a damaged log during a trial leaves Lockdown off`(open: Bool) throws {
        let harness = try ControllerHarness()
        var trial = CutoverRecord(
            profileID: harness.profile.id, ownerUID: 501, deadline: Date(timeIntervalSince1970: 100), awakeDeadline: .seconds(60),
        )
        if !open {
            trial.state = .confirmed
        }
        try harness.journal.mutate(generation: nil) { $0.cutover = trial }
        try harness.journal.mutate(generation: nil) { $0.pfToken = "synthetic" }
        var log = try #require(try harness.directory.read("journal.log"))
        log[log.count - 1] ^= 1
        try harness.directory.replace("journal.log", with: log)
        let journal = try DaemonJournal(directory: harness.directory, repairingDamage: true)
        #expect(journal.replacedDamagedFiles)
        #expect(journal.snapshot().cutover == trial)
        #expect(journal.snapshot().settings.lockdown == !open)
    }

    /// A build that does not know the two IPv6 routes would leave them on the physical interface, so it must refuse the
    /// document that holds them, and only that one.
    @Test
    func `an IPv6 router raises the journal to version three for as long as it is held`() throws {
        let harness = try ControllerHarness()
        func stored() throws -> Int? {
            let bytes = try #require(try harness.directory.read("journal.json"))
            return try (JSONSerialization.jsonObject(with: bytes) as? [String: Any])?["schemaVersion"] as? Int
        }
        let generation = try harness.journal.allocate(intent: nil)
        #expect(try stored() == 2)
        var resource = GenerationResources(generation: generation)
        resource.canaryRoute = try OwnedCanaryRoute(identity: TunnelIdentity(name: "en0", interfaceIndex: 4), router: "192.0.2.254")
            .withIPv6Router("fe80::1")
        try harness.journal.mutate(generation: generation) { $0.resources = [resource] }
        // In the log, where an older build meets it after the checkpoint of version two, and in the next checkpoint.
        #expect(try DaemonJournal(directory: harness.directory).snapshot().schemaVersion == 3)
        #expect(try DaemonJournal(directory: harness.directory).snapshot() == harness.journal.snapshot())
        _ = try harness.journal.allocate(intent: nil)
        #expect(try stored() == 3)
        #expect(try DaemonJournal(directory: harness.directory).snapshot().resources == [resource])
        try harness.journal.mutate(generation: nil) { $0.resources = [] }
        #expect(harness.journal.snapshot().schemaVersion == 2)
        #expect(try DaemonJournal(directory: harness.directory).snapshot() == harness.journal.snapshot())
    }

    /// As the first build with the IPv6 routes wrote it: the router in a document of version two.
    @Test
    func `a version two journal with an IPv6 router opens and is rewritten as version three`() throws {
        let harness = try ControllerHarness()
        let stored = #"""
        {"schemaVersion":2,"generation":1,"journalSequence":4,"pendingSecretDeletions":[],"entries":[],"lastGoodAddresses":{},
        "settings":{"lockdown":false,"allowLAN":true,"captiveWindowSeconds":300,"notifications":true},
        "pfPolicy":{"disconnected":{}},
        "resources":[{"generation":1,"attemptedSteps":[],"addresses":[],"routeFlags":16384,"routes":[],
        "canaryRoute":{"identity":{"name":"en0","interfaceIndex":4},"router":"192.0.2.254","portRoutes":false,"ipv6Router":"fe80::1"}}]}
        """#
        try harness.directory.replace("journal.json", with: Data(stored.utf8))
        try harness.directory.truncate("journal.log", to: 0, durable: true)
        let journal = try DaemonJournal(directory: harness.directory)
        #expect(journal.snapshot().resources.first?.canaryRoute?.ipv6Router == "fe80::1")
        #expect(journal.snapshot().schemaVersion == 3)
        let rewritten = try #require(try harness.directory.read("journal.json"))
        #expect(try JSONDecoder().decode(DaemonJournalDocument.self, from: rewritten).schemaVersion == 3)
    }

    @Test
    func `a journal of a newer version and a healthy one are never replaced`() throws {
        let harness = try ControllerHarness()
        try harness.journal.mutate(generation: nil) { $0.settings.captiveWindowSeconds = 60 }
        let healthy = try DaemonJournal(directory: harness.directory, repairingDamage: true)
        #expect(!healthy.replacedDamagedFiles && !healthy.snapshot().settings.lockdown)
        var newer = DaemonJournalDocument(); newer.schemaVersion = 4
        let bytes = try JSONEncoder().encode(newer)
        try harness.directory.replace("journal.json", with: bytes)
        #expect(throws: DaemonFailure.journalInvalidVersion) {
            _ = try DaemonJournal(directory: harness.directory, repairingDamage: true)
        }
        #expect(try harness.directory.read("journal.json") == bytes)
        #expect(try harness.directory.read("journal.json.damaged") == nil)
    }

    /// #224: a newer version may have dropped or changed fields, so its document need not decode here at all.
    @Test(arguments: [false, true], [false, true])
    func `a newer checkpoint is refused before its other fields are decoded`(incompatible: Bool, repairing: Bool) throws {
        let harness = try ControllerHarness()
        try harness.journal.mutate(generation: nil) { $0.settings.captiveWindowSeconds = 60 }
        var newer = DaemonJournalDocument(); newer.schemaVersion = 4
        var fields = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(newer)) as? [String: Any])
        if incompatible { fields["entries"] = nil }
        let checkpoint = try JSONSerialization.data(withJSONObject: fields)
        try harness.directory.replace("journal.json", with: checkpoint)
        let log = try #require(try harness.directory.read("journal.log"))
        #expect(!log.isEmpty)
        #expect(throws: DaemonFailure.journalInvalidVersion) {
            _ = try DaemonJournal(directory: harness.directory, repairingDamage: repairing)
        }
        try Self.expectUntouched(harness, checkpoint: checkpoint, log: log)
    }

    /// A version can also rise in the log, after a checkpoint this build reads (as version three does with an IPv6 router).
    @Test(arguments: [false, true])
    func `a log that moves on to a newer version is refused before its fields are decoded`(repairing: Bool) throws {
        let harness = try ControllerHarness()
        _ = try harness.journal.allocate(intent: nil)
        let checkpoint = try #require(try harness.directory.read("journal.json"))
        let body = try JSONSerialization.data(withJSONObject: [
            "sequence": harness.journal.sequence + 1, "durable": true, "set": ["schemaVersion": 4], "removed": ["settings"],
        ])
        var log = Data((0 ..< 4).map { UInt8(truncatingIfNeeded: body.count >> ($0 * 8)) })
        log.append(body); log.append(contentsOf: SHA256.hash(data: body))
        try harness.directory.replace("journal.log", with: log)
        #expect(throws: DaemonFailure.journalInvalidVersion) {
            _ = try DaemonJournal(directory: harness.directory, repairingDamage: repairing)
        }
        try Self.expectUntouched(harness, checkpoint: checkpoint, log: log)
    }

    private static func expectUntouched(_ harness: ControllerHarness, checkpoint: Data, log: Data) throws {
        #expect(try harness.directory.read("journal.json") == checkpoint)
        #expect(try harness.directory.read("journal.log") == log)
        #expect(try !harness.directory.filenames().contains { $0.hasSuffix(".damaged") })
    }

    @Test
    func `journal survives restart and fences stale writes without publishing them`() throws {
        let harness = try ControllerHarness()
        #expect(GenerationResources.protocol2RouteFlag == RTF_PROTO2)
        let first = try harness.journal.allocate(intent: nil)
        let second = try harness.journal.allocate(intent: nil)
        #expect(throws: DaemonFailure.journalStaleGeneration) {
            try harness.journal.mutate(generation: first) { $0.pfPolicy = .connected(interfaceName: "foreign", endpoints: []) }
        }
        let restarted = try DaemonJournal(directory: harness.directory)
        #expect(restarted.snapshot().generation == second)
        #expect(restarted.snapshot().pfPolicy == .disconnected)
        try restarted.mutate(generation: second) { $0.generation = Generation(rawValue: UInt64.max) }
        #expect(throws: DaemonFailure.journalExhausted) { _ = try restarted.allocate(intent: nil) }
    }
}
