// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Testing
import WGEXCore
import WGEXProfileStore
import WGEXTesting
import WGEXUI

@MainActor
internal struct TVAppModelTests {
    @Test(.timeLimit(.minutes(1))) internal func `importing while connected keeps the active profile selected`() async throws {
        let app = TVAppModel(arguments: ["-WGEXFakeBackend"])
        defer { try? FileManager.default.removeItem(at: app.container) }
        let subscription = Task { await app.run() }
        defer { subscription.cancel() }
        while app.sampledAt == nil {
            await Task.yield()
        }
        try await addFixture(app, name: "First")
        let original = try #require(app.selectedID)
        await app.connect()
        while !TVConnectionState.isRunning(app.status.phase) {
            await Task.yield()
        }
        try await addFixture(app, name: "Second")
        #expect(app.profiles.count == 2)
        #expect(app.selectedID == original)
        #expect(app.selected?.name == "First")
    }

    @Test internal func `editor policy survives storage and settings application`() async throws {
        let app = TVAppModel(arguments: ["-WGEXFakeBackend"])
        defer { try? FileManager.default.removeItem(at: app.container) }
        try await addFixture(app, name: "Editor")
        let profile = try #require(app.selected)
        await app.openEditor(profile)
        let editor = try #require(app.editor)
        editor.draft.protection.tv.allowLAN = false
        editor.draft.protection.dnsPolicy = .systemDefault
        let edited = try editor.validatedProfile()
        let keys = try editor.makeSecrets()
        try app.stageImport(edited, keys: keys, connect: false, applyDefaults: false)
        #expect(await app.finishStagedImport())
        #expect(app.selected?.protection.tv.allowLAN == false)
        #expect(app.settings.allowLAN == false)
        #expect(app.selected?.protection.dnsPolicy == .systemDefault)
        let stored = try await app.store.load(profile.id)
        #expect(stored.protection.dnsPolicy == .systemDefault)
    }

    @Test(.timeLimit(.minutes(1))) internal func `delete retires only the deleted profiles stored identities`() async throws {
        let app = TVAppModel(arguments: ["-WGEXFakeBackend"])
        defer { try? FileManager.default.removeItem(at: app.container) }
        try await addFixture(app, name: "Delete")
        let removed = try #require(app.selected)
        let removedIDs = try identities(removed)
        try await addFixture(app, name: "Keep")
        let kept = try #require(app.selected)
        let keptIDs = try identities(kept)
        #expect(removedIDs.count == 2)
        #expect(keptIDs.count == 2)
        await app.openEditor(kept)
        let before = try #require(app.editor)
        let expected = try before.makeSecrets()
        for id in removedIDs + keptIDs {
            #expect(try await app.secrets.exists(id))
        }
        await app.delete(removed)
        #expect(app.message == nil)
        #expect(app.profiles == [kept])
        #expect(try await app.store.list() == [kept])
        for id in removedIDs {
            #expect(try await app.secrets.exists(id) == false)
        }
        for id in keptIDs {
            #expect(try await app.secrets.exists(id))
        }
        app.editor = nil
        try await app.openEditor(app.store.load(kept.id))
        let reopened = try #require(app.editor)
        let actual = try reopened.makeSecrets()
        for reference in expected.references.keys {
            let equal = try actual.withKey(reference) { left in
                try expected.withKey(reference) { left.elementsEqual($0) }
            }
            #expect(equal)
        }
    }

    @Test internal func `deleting the selected tunnel leaves the settings of the next one alone`() async throws {
        let app = TVAppModel(arguments: ["-WGEXFakeBackend"])
        defer { try? FileManager.default.removeItem(at: app.container) }
        try await addFixture(app, name: "System DNS")
        use(app, alwaysOn: false, allowLAN: false, dnsPolicy: .systemDefault)
        await app.saveSettings()
        let kept = try #require(app.selected)
        try await addFixture(app, name: "Delete")
        use(app, alwaysOn: true, allowLAN: true, dnsPolicy: .tunnelAll)
        await app.saveSettings()
        let removed = try #require(app.selected)
        #expect(removed.id != kept.id && removed.protection.dnsPolicy == .tunnelAll)
        await app.delete(removed)
        #expect(app.selectedID == kept.id)
        try await expectSystemPolicy(app, app.store.load(kept.id))
    }

    @Test internal func `a received profile keeps the name and settings of the tunnel it replaces`() async throws {
        let app = TVAppModel(arguments: ["-WGEXFakeBackend"])
        defer { try? FileManager.default.removeItem(at: app.container) }
        try await addFixture(app, name: "Living room")
        use(app, alwaysOn: false, allowLAN: false, dnsPolicy: .systemDefault)
        await app.saveSettings()
        let replaced = try #require(app.selected)
        try await addFixture(app, name: "Office", fixture: "ipv6-dual-stack")
        use(app, alwaysOn: true, allowLAN: true, dnsPolicy: .tunnelAll)
        await app.saveSettings()
        let office = try #require(app.selected)
        try await app.acceptPairing(EditorFixtures.parsed("single-peer-full-tunnel"))
        #expect(app.message == nil && !app.busy)
        #expect(app.profiles.count == 2 && app.selectedID == replaced.id)
        let stored = try await app.store.load(replaced.id)
        #expect(stored.name == "Living room")
        expectSystemPolicy(app, stored)
        #expect(try await app.store.load(office.id).protection.dnsPolicy == .tunnelAll)
        #expect(try await app.store.loadSettings().app.selectedProfileID == replaced.id)
    }

    @Test internal func `a received profile that is new gets a free name and is selected`() async throws {
        let app = TVAppModel(arguments: ["-WGEXFakeBackend"])
        defer { try? FileManager.default.removeItem(at: app.container) }
        try await addFixture(app, name: "Home")
        try await app.acceptPairing(EditorFixtures.parsed("ipv6-dual-stack")) // The fixture is called Home as well.
        #expect(app.profiles.map(\.name) == ["Home", "Home 2"])
        #expect(app.selected?.name == "Home 2")
        #expect(try await app.store.loadSettings().app.selectedProfileID == app.selectedID)
    }

    @Test(.timeLimit(.minutes(1))) internal func `a late press of Connect does not stop the running tunnel`() async throws {
        let app = TVAppModel(arguments: ["-WGEXFakeBackend"])
        defer { try? FileManager.default.removeItem(at: app.container) }
        let subscription = Task { await app.run() }
        defer { subscription.cancel() }
        while app.sampledAt == nil {
            await Task.yield()
        }
        try await addFixture(app, name: "Home")
        let id = try #require(app.selectedID)
        let fake = try #require(app.backend as? FakeTunnelBackend)
        await app.perform(.connect)
        while !TVConnectionState.isRunning(app.status.phase) {
            await Task.yield()
        }
        await app.perform(.connect, on: app.selected)
        #expect(!fake.calls.contains(.stop(id)))
        await app.perform(.disconnect)
        #expect(fake.calls.contains(.stop(id)))
    }

    @Test internal func `a build without a tunnel changes and receives nothing but keeps its display settings`() async throws {
        let app = TVAppModel(arguments: ["-WGEXFakeBackend"], capability: .unavailable)
        defer { try? FileManager.default.removeItem(at: app.container) }
        let stored = try EditorFixtures.profile()
        try await app.store.save(stored)
        await app.run()
        #expect(app.message == nil && app.selectedID == stored.id && app.status.protection == .unknown)
        app.settings.dnsPolicy = .systemDefault; app.settings.privacyAccepted = true
        await app.saveSettings()
        await app.perform(.connect)
        #expect(app.message == nil)
        #expect(try await app.store.load(stored.id).protection.dnsPolicy == stored.protection.dnsPolicy)
        await #expect(throws: TunnelError.cancelled) { try await app.acceptPairing(EditorFixtures.parsed()) }
        #expect(app.profiles.map(\.id) == [stored.id])
    }

    private func use(_ app: TVAppModel, alwaysOn: Bool, allowLAN: Bool, dnsPolicy: DNSPolicy) {
        app.settings.alwaysOn = alwaysOn; app.settings.allowLAN = allowLAN; app.settings.dnsPolicy = dnsPolicy
    }

    private func expectSystemPolicy(_ app: TVAppModel, _ stored: TunnelProfile) {
        #expect(stored.onDemand == .off && !stored.protection.tv.allowLAN && stored.protection.dnsPolicy == .systemDefault)
        #expect(!app.settings.alwaysOn && !app.settings.allowLAN && app.settings.dnsPolicy == .systemDefault)
    }

    private func identities(_ profile: TunnelProfile) throws -> [SecretID] {
        try ([profile.secrets.privateKey] + Array(profile.secrets.presharedKeys.values)).map { reference in
            guard case let .daemonStore(id) = reference else { throw ConfigurationError.invalidSecretReference }
            return SecretID(profileID: profile.id, kind: reference == profile.secrets.privateKey ? .privateKey : .presharedKey, id: id)
        }
    }

    private func addFixture(_ app: TVAppModel, name: String, fixture: String = "single-peer-full-tunnel") async throws {
        app.paste.text = try FixtureLoader.repository().text("conf/\(fixture).conf")
        app.paste.prepare(existing: app.profiles)
        let review = try #require(app.paste.review)
        review.name = name
        #expect(review.confirm { profile, keys in try app.stageImport(profile, keys: keys, connect: false) })
        #expect(await app.finishStagedImport())
    }
}
