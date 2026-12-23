// SPDX-License-Identifier: MIT

import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

private struct RevisionRefreshTests {
    /// M04-T34 review: the recovery install after a reinstall never overwrites a registration the daemon has, and never
    /// reaches a daemon on any connection but the one whose install it verified.
    @Test func `a recovery install is create-only and tied to the verified connection`() async throws {
        let (service, _, transport, client) = clientFixture()
        let profile = TunnelProfile(id: service.id, name: "Kept")
        #expect(try await client.verifiedConnection() == nil)
        _ = try await client.connect()
        let connection = try #require(try await client.verifiedConnection())
        #expect(try await client.installMissing(profile, onConnection: connection))
        #expect(try await !client.installMissing(profile, onConnection: connection))
        func profileRequests() async -> [String] {
            await transport.requests.compactMap {
                switch $0 {
                case .profileRevision: "revision"
                case let .installProfileCAS(_, expected): "install expecting \(expected.map { String($0) } ?? "none")"
                default: nil
                }
            }
        }
        #expect(await profileRequests() == ["revision", "install expecting none", "revision"])
        await transport.interrupt()
        let sent = await profileRequests().count
        await #expect(throws: DaemonError.disconnected) { try await client.installMissing(profile, onConnection: connection) }
        #expect(await profileRequests().count == sent)
        await client.disconnect()
    }

    @Test func `reload can explicitly refresh the accepted revision`() async throws {
        let (service, dispatcher, transport, client) = clientFixture()
        var profile = TunnelProfile(id: service.id, name: "Initial")
        try await client.install(profile)
        let other = DaemonClient(transport: RecordingClientTransport(dispatcher), clientVersion: "1", clientBuild: 10)
        profile.name = "Other client"
        try await other.install(profile)
        #expect(try await client.refreshRevision(profile.id) == 2)
        profile.name = "Reviewed edit"
        try await client.install(profile)
        #expect(await transport.requests.filter {
            if case .profileRevision = $0 {
                true
            } else {
                false
            }
        }.count == 2)
        await client.disconnect(); await other.disconnect()
    }

    @Test(arguments: [DaemonError.disconnected, .tunnel(.timedOut)])
    func `unknown CAS outcomes discard the cached revision`(_ failure: DaemonError) async throws {
        let (service, _, transport, client) = clientFixture()
        var profile = TunnelProfile(id: service.id, name: "Initial")
        try await client.install(profile)
        await transport.loseNextCASReply(failure)
        profile.name = "Accepted but reply lost"
        await #expect(throws: TunnelError.self) { try await client.install(profile) }
        profile.name = "Later explicit save"
        try await client.install(profile)
        #expect(await transport.requests.filter {
            if case .profileRevision = $0 {
                true
            } else {
                false
            }
        }.count == 2)
        let revisions = await transport.requests.compactMap { request -> UInt64?? in
            if case let .installProfileCAS(_, revision) = request {
                return .some(revision)
            }
            return nil
        }
        #expect(revisions == [nil, 1, 2])
        await client.disconnect()
    }

    @Test func `known CAS refusal retains the revision without a fresh query`() async throws {
        let (service, _, transport, client) = clientFixture()
        var profile = TunnelProfile(id: service.id, name: "Initial")
        try await client.install(profile)
        await transport.override(.error(.busy))
        profile.name = "Explicit retry"
        await #expect(throws: TunnelError.busy) { try await client.install(profile) }
        await transport.override(nil)
        try await client.install(profile)
        #expect(await transport.requests.filter { $0 == .profileRevision(profile.id) }.count == 1)
        await client.disconnect()
    }

    @Test func `failed reload leaves conflict blocked without querying or replaying CAS`() async throws {
        let (service, dispatcher, transport, client) = clientFixture()
        var profile = TunnelProfile(id: service.id, name: "Initial")
        try await client.install(profile)
        let other = DaemonClient(transport: RecordingClientTransport(dispatcher), clientVersion: "1", clientBuild: 10)
        profile.name = "Winner"
        try await other.install(profile)
        profile.name = "Stale edit"
        await #expect(throws: TunnelError.revisionConflict) { try await client.install(profile) }
        await transport.override(.error(.disconnected))
        await #expect(throws: DaemonError.disconnected) { try await client.refreshRevision(profile.id) }
        await transport.override(nil)
        let requests = await transport.requests.count
        await #expect(throws: TunnelError.revisionConflict) { try await client.install(profile) }
        #expect(await transport.requests.count == requests)
        #expect(try await other.refreshRevision(profile.id) == 2)
        await client.disconnect(); await other.disconnect()
    }

    /// A save of a new tunnel that is rolled back removes the registration it had made; the corrected save uses the same id.
    @Test(arguments: [false, true])
    func `a removed registration is forgotten, so the same tunnel can be installed again`(alreadyGone: Bool) async throws {
        let (service, _, transport, client) = clientFixture()
        var profile = TunnelProfile(id: service.id, name: "First save")
        try await client.install(profile)
        try await client.removeRegistration(profile.id, purgeSecrets: true)
        profile.name = "Second save"
        try await client.install(profile)
        if alreadyGone {
            // Another client removed it: the refusal is passed on, and still ends what this client remembered.
            #expect(await service.handleRemoval(of: profile.id) == .ok)
            await transport.override(.error(.profileNotFound(profile.id)), for: .removeProfile)
            await #expect(throws: DaemonError.profileNotFound(profile.id)) {
                try await client.removeRegistration(profile.id, purgeSecrets: true)
            }
            profile.name = "Third save"
            try await client.install(profile)
        }
        #expect(await !client.isConflicted(profile.id))
        let expected = await transport.requests.compactMap { request -> UInt64?? in
            if case let .installProfileCAS(_, revision) = request {
                return .some(revision)
            }
            return nil
        }
        #expect(expected.allSatisfy { $0 == nil }, "a revision of a removed registration was sent")
        await client.disconnect()
    }

    @Test func `an edit the daemon missed replaces its older registration, but never another client's`() async throws {
        let (service, dispatcher, _, client) = clientFixture()
        var profile = TunnelProfile(id: service.id, name: "Initial")
        try await client.install(profile)
        profile.name = "Saved while the service was away"
        let connection = try #require(try await client.verifiedConnection())
        #expect(try await !client.installMissing(profile, onConnection: connection))
        #expect(try await client.installMissing(profile, onConnection: connection, replacing: true))
        let other = DaemonClient(transport: RecordingClientTransport(dispatcher), clientVersion: "1", clientBuild: 10)
        #expect(try await other.refreshRevision(profile.id) == 2)
        profile.name = "Other client"
        try await other.install(profile)
        profile.name = "Stale edit"
        await #expect(throws: DaemonError.tunnel(.revisionConflict)) {
            try await client.installMissing(profile, onConnection: connection, replacing: true)
        }
        #expect(await client.isConflicted(profile.id))
        #expect(try await other.refreshRevision(profile.id) == 3)
        await client.disconnect(); await other.disconnect()
    }
}
