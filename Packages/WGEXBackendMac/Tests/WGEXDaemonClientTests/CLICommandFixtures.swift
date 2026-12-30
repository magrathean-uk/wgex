// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import Synchronization
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol
import WGEXProfileStore

/// Shared stand-ins for the `wgex` command tests: a daemon service double, synthetic tunnels, and the running app as the
/// command line sees it.
internal struct CLIService: ServiceControlling {
    internal var state: AsyncStream<ServiceState> { AsyncStream { $0.finish() } }
    internal func register() async throws(ServiceError) { throw .hostGuard }
    internal func unregister() async throws(ServiceError) { throw .hostGuard }
    internal func openApproval() {}
}

internal extension CLITunnelCatalog {
    /// For a command that needs no saved tunnel. The default catalog is the app's own store, so it would read the profiles of
    /// whoever runs the tests.
    static let empty = CLITunnelCatalog { CLITunnelReading(tunnels: []) }
}

/// Synthetic keys only: patterned bytes, never a real key.
internal enum Sample {
    internal static func key(_ seed: Int) -> String {
        Data((0 ..< 32).map { UInt8(truncatingIfNeeded: $0 &* (seed &+ 3) &+ seed) }).base64EncodedString()
    }

    internal static let privateKey = key(1)
    internal static let peerKey = key(2)

    internal static func conf(dns: Bool = true, hook: Bool = false, key: String = privateKey) -> String {
        "[Interface]\nPrivateKey = \(key)\nAddress = 10.0.0.2/32\n" + (dns ? "DNS = 10.0.0.1\n" : "")
            + (hook ? "PostUp = echo up\n" : "")
            + "[Peer]\nPublicKey = \(peerKey)\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n"
    }

    internal static func tunnel(
        _ name: String,
        id: UUID = UUID(),
        killSwitch: Bool = false,
        conf text: String = conf(),
    ) throws -> TunnelProfile {
        var bytes = Array(text.utf8)
        var profile = try parseWgQuick(&bytes, name: name).profile
        profile = profile.importedCopy(id: id, macOptions: MacProfileOptions())
        // As the app saves it: the key lives in the secret store under a reference, never in the document.
        profile.secrets.privateKey = .daemonStore(id: UUID())
        profile.protection.ipv6Policy = .blockOutside
        profile.protection.killSwitch = killSwitch
        return profile
    }
}

/// The running app as the command line sees it: whether it is up, what it was asked, and what it answers.
internal final class AppDouble: Sendable {
    private struct State {
        var running = true
        var opened: [URL] = []
        var requests: [CLIAppRequest] = []
        var answer: @Sendable (CLIAppRequest) -> CLIAppResponse = { CLIAppResponse(id: $0.id, status: .done) }
    }

    private let state = Mutex(State())
    internal var opened: [URL] { state.withLock { $0.opened } }
    internal var requests: [CLIAppRequest] { state.withLock { $0.requests } }
    internal func setRunning(_ running: Bool) { state.withLock { $0.running = running } }
    internal func answer(_ answer: @escaping @Sendable (CLIAppRequest) -> CLIAppResponse) { state.withLock { $0.answer = answer } }

    internal var link: CLIAppLink {
        CLIAppLink(
            isRunning: { self.state.withLock { $0.running } },
            openForImport: { url in self.state.withLock { $0.opened.append(url) }; return true },
            send: { request in
                let answer = self.state.withLock { state in
                    state.requests.append(request)
                    return state.answer
                }
                return answer(request)
            },
        )
    }
}

internal func cli(
    tunnels: [TunnelProfile] = [], app: AppDouble = AppDouble(), client: DaemonClient, catalog: CLITunnelCatalog? = nil,
    user: uid_t = 501,
) -> WGEXCLICore {
    WGEXCLICore(
        client: client, service: CLIService(), catalog: catalog ?? CLITunnelCatalog { CLITunnelReading(tunnels: tunnels) },
        app: app.link, effectiveUserID: { user },
    )
}

/// Runs `send` beside a responder that polls `respond` until it has something. However `send` ends, the responder is
/// cancelled and joined before this returns, so it neither waits forever nor touches a directory after its removal.
internal func responding<Seen: Sendable, Value>(
    with respond: @escaping @Sendable () throws -> Seen?, while send: () async throws -> Value,
) async throws -> (value: Value, seen: Seen?) {
    let responder = Task<Seen?, any Error> {
        let deadline = ContinuousClock.now + .seconds(20)
        while !Task.isCancelled, ContinuousClock.now < deadline {
            if let seen = try respond() { return seen }
            do { try await Task.sleep(for: .milliseconds(5)) } catch { break }
        }
        return nil
    }
    do {
        let value = try await send()
        responder.cancel()
        return try await (value, responder.value)
    } catch {
        responder.cancel()
        _ = await responder.result
        throw error
    }
}

internal func scratch() throws -> URL {
    let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("wgex-cli-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

/// Writes a profile document the way the app's store lays it out, so the read-only catalog can be checked against real files.
internal enum ProfileDocumentFixture {
    internal static func write(_ profile: TunnelProfile, to directory: URL, schemaVersion: Int? = nil) throws {
        var document = ProfileDocument(profile: profile)
        if let schemaVersion { document.schemaVersion = schemaVersion }
        try document.encoded().write(to: directory.appendingPathComponent(profile.id.uuidString + ".json"))
    }
}
