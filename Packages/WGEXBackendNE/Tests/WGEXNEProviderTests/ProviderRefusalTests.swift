// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXEngineInterface
import WGEXNEProvider

/// A start and a reload that iOS stops before the engine runs: locked keys, refused settings, no tunnel descriptor.
@Suite(.timeLimit(.minutes(1)))
private struct ProviderRefusalTests {
    enum Refusal: CaseIterable, Sendable {
        case lockedKeys, settings, descriptor

        var failure: TunnelError {
            self == .lockedKeys ? .secretsUnavailable : .backendUnavailable
        }

        /// The category the app reads.
        var code: ProviderFailureError.Code {
            self == .lockedKeys ? .secretsUnavailable : .other
        }
    }

    private struct Harness {
        let clock = TestClock()
        let system: FakeProviderSystem
        let secrets = FakeSecretLoader()
        let factory = RecordingEngineFactory()
        let controller: ProviderController
        let profile: TunnelProfile

        init() throws {
            system = FakeProviderSystem(clock: clock, opening: nil)
            profile = try GoldenFixture.profile()
            let factory = factory
            controller = ProviderController(
                system: system, profiles: FakeProfileLoader(profile: profile), secrets: secrets, resolver: FakeResolver(),
                clock: clock, platform: .iOS, engineFactory: { try factory.make($0) },
            )
        }

        func start() async throws {
            try await controller.startTunnel(profileID: profile.id)
        }

        func arm(_ refusal: Refusal) async {
            switch refusal {
            case .lockedKeys: secrets.faults.arm("secrets", error: TunnelError.secretsUnavailable)
            case .settings: system.faults.arm("apply", error: SettingsRefused())
            case .descriptor: await system.setDescriptor(-1)
            }
        }

        func expectFailed(_ refusal: Refusal) async {
            let failed = TunnelPhase.failed(
                refusal.failure, blockedByPolicy: false, needsSecrets: refusal == .lockedKeys,
            )
            #expect(await controller.status.phase == failed)
            // Nothing stays applied for a tunnel that does not run.
            #expect(await system.settings.last == .some(nil))
            #expect(ProviderFailureError.code(for: refusal.failure) == refusal.code)
        }
    }

    @Test(arguments: Refusal.allCases)
    func `a refused start fails with its reason and leaves nothing behind`(_ refusal: Refusal) async throws {
        let h = try Harness()
        await h.arm(refusal)
        await #expect(throws: refusal.failure) { try await h.start() }
        await h.expectFailed(refusal)
        #expect(h.factory.engines.isEmpty)
        // NE takes the thrown error; the extension does not cancel as well.
        #expect(await h.system.cancels.isEmpty)
    }

    @Test(arguments: Refusal.allCases)
    func `a refused reload ends the running tunnel once with its reason`(_ refusal: Refusal) async throws {
        let h = try Harness()
        try await h.start()
        await h.arm(refusal)
        await #expect(throws: refusal.failure) { try await h.start() }
        await h.expectFailed(refusal)
        #expect(h.factory.engines.count == 1)
        #expect(await h.factory.engines[0].isShutDown)
        #expect(await h.system.cancels == [refusal.failure])
    }

    @Test
    func `a missing descriptor is named in the log`() async throws {
        let h = try Harness()
        await h.arm(.descriptor)
        await #expect(throws: TunnelError.backendUnavailable) { try await h.start() }
        let reply = try await #require(h.controller.handle(ProviderCodec.encode(ProviderMessage.logs(since: nil))))
        guard case let .logs(lines) = try ProviderCodec.decode(ProviderReply.self, from: reply) else {
            Issue.record("No logs reply"); return
        }
        #expect(lines.contains("No tunnel interface descriptor found"))
    }
}

/// The saved profile as the extension reads it: every way it can be unusable reaches the app as something to act on.
private struct ProfileLoaderTests {
    private func load(_ contents: Data?, id: UUID) async throws -> TunnelProfile {
        let container = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-loader-\(UUID().uuidString)")
        let directory = container.appendingPathComponent("profiles", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: container) }
        if let contents {
            try contents.write(to: directory.appendingPathComponent("\(id.uuidString).json"))
        }
        return try await AppGroupProfileLoader(container: container).load(id)
    }

    /// The profile's document as this version writes it, with another envelope version.
    private func document(_ profile: TunnelProfile, version: Int) throws -> Data {
        let object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(profile))
        return try JSONSerialization.data(withJSONObject: ["schemaVersion": version, "profile": object])
    }

    @Test
    func `a missing profile, a damaged one and one from a newer version ask for a review of the tunnel`() async throws {
        let profile = try GoldenFixture.profile()
        let id = profile.id
        await #expect(throws: TunnelError.profileNotFound(id)) { try await load(nil, id: id) }
        await #expect(throws: TunnelError.invalidConfiguration(.invalidProfile)) { try await load(Data("{".utf8), id: id) }
        await #expect(throws: TunnelError.invalidConfiguration(.invalidProfile)) {
            try await load(document(profile, version: 9999), id: id)
        }
        for error in [TunnelError.profileNotFound(id), .invalidConfiguration(.invalidProfile)] {
            #expect(ProviderFailureError.code(for: error) == .invalidConfiguration)
        }
    }

    @Test
    func `a newer profile schema is a configuration problem and a file still locked waits for the first unlock`() {
        let id = UUID()
        let newer = AppGroupProfileLoader.failure(ConfigurationError.unsupportedSchema(99), loading: id)
        #expect(newer == .invalidConfiguration(.invalidProfile))
        #expect(AppGroupProfileLoader.failure(CocoaError(.fileReadNoPermission), loading: id) == .secretsUnavailable)
        #expect(AppGroupProfileLoader.failure(CocoaError(.fileReadUnknown), loading: id) == .backendUnavailable)
        #expect(AppGroupProfileLoader.failure(CancellationError(), loading: id) == .cancelled)
    }
}
