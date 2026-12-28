// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import Synchronization
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol
import WGEXEngineInterface
import WGEXTesting

/// Fails one directory scan as `readdir` does, with nil and an errno, after `names` entries other than "." and "..".
package final class FailingScan: Sendable {
    private let left = Mutex<Int?>(nil)

    package init() {}

    package func arm(after names: Int) {
        left.withLock { $0 = names }
    }

    package func next(_ stream: UnsafeMutablePointer<DIR>) -> UnsafeMutablePointer<dirent>? {
        if left.withLock({ $0 == 0 }) {
            left.withLock { $0 = nil }
            errno = EIO
            return nil
        }
        guard let entry = readdir(stream) else { return nil }
        let first = entry.pointee.d_name.0, second = entry.pointee.d_name.1, third = entry.pointee.d_name.2
        let dot = CChar(UInt8(ascii: "."))
        if !(first == dot && (second == 0 || (second == dot && third == 0))) {
            left.withLock { $0 = $0.map { $0 - 1 } }
        }
        return entry
    }
}

package final class ControllerHarness: Sendable {
    package let root: URL
    package let directory: StateDirectory
    package let journal: DaemonJournal
    package let store: DaemonSecretStore
    package let registry: ProfileRegistry
    package let trace = HostTrace()
    package let ports: HostPorts
    package let clock = HostClock()
    package let profile: TunnelProfile
    package let controller: TunnelController
    package static let uid: UInt32 = 501
    package static let underlay = UnderlaySnapshot(v4: 4, v6: 6, resolvers: ["192.0.2.53"], interfaceNames: ["underlay-test"])

    package init(
        gate: StepGate = StepGate(),
        secureInstall: any SecureInstallChecking = VerifiedSecureInstall(),
        diagnostics: any DaemonDiagnosticsProviding = UnavailableDaemonDiagnostics(),
        policyFactory: (@Sendable (DaemonJournal) throws -> any DaemonPolicyManaging)? = nil,
        journalTransform: (@Sendable (DaemonJournal) -> any DaemonJournalling)? = nil,
        repositoryTransform: (@Sendable (any ProfileRepository) -> any ProfileRepository)? = nil,
        underlay: UnderlaySnapshot = ControllerHarness.underlay,
        watchdogClock: any DaemonClock? = nil,
        operationLog: (@Sendable (String) -> Void)? = nil,
        portsTransform: (@Sendable (DaemonPorts) -> DaemonPorts)? = nil,
        interfaces: any NetworkInterfaceClassifying = StaticInterfaceClassifier(),
        secretsTransform: (@Sendable (any TunnelSecretStoring) -> any TunnelSecretStoring)? = nil,
        executableIdentity: DaemonExecutableIdentity? = nil,
        killSwitch: Bool = true,
        selfTestProbes: any SelfTestProbing? = nil,
        hookLines: [HookLine] = [],
        hooks: (@Sendable (HostTrace) -> HookService)? = nil,
        nextEntry: @escaping StateDirectory.EntryReader = { readdir($0) },
    ) throws {
        root = try StateDirectory.temporaryRoot().appendingPathComponent("wgex-core-" + UUID().uuidString)
        directory = try StateDirectory(root: root, observingWrites: { _ in }, nextEntry: nextEntry)
        journal = try DaemonJournal(directory: directory)
        store = try DaemonSecretStore(directory: directory, keyProvider: InMemoryDaemonKeyProvider(key: Self.wrappingKey()))
        let repository = try DirectoryProfileRepository(directory: directory)
        registry = ProfileRegistry(repository: repositoryTransform?(repository) ?? repository, secrets: store, bundles: store)
        ports = HostPorts(trace: trace)
        var made = try Self.makeProfile(killSwitch: killSwitch)
        made.hooks = hookLines
        profile = made
        let seams = try DaemonPorts(
            engineFactory: ports,
            routes: ports,
            dns: ports,
            policy: policyFactory?(journal) ?? ports,
            resolver: ports,
            device: ports,
            verifier: ports,
            reality: ports, selfTest: selfTestProbes ?? UnavailableSelfTestProbes(),
        )
        let spy = ControllerSecretSpy(base: store, trace: trace)
        controller = TunnelController(
            registry: registry, secureInstall: secureInstall,
            journal: journalTransform?(journal) ?? journal,
            secrets: secretsTransform?(spy) ?? spy,
            ports: portsTransform?(seams) ?? seams,
            underlay: underlay,
            clock: clock,
            steps: gate, diagnostics: diagnostics, operationClock: watchdogClock ?? clock,
            operationLog: operationLog, interfaces: interfaces, executableIdentity: executableIdentity,
            hooks: hooks?(trace),
        )
    }

    deinit { try? FileManager.default.removeItem(at: root) }
    package func install() async throws {
        try await registry.installProfile(profile, expectedRevision: nil, connectionUID: Self.uid)
    }

    package func start() async throws -> Generation {
        try await controller.start(profileID: profile.id, connectionUID: Self.uid, secrets: Self.bundle())
    }

    /// The profile's server answers. A tunnel without a handshake is set up, but no retry calls it active again.
    package func handshake(_ generation: Generation, on controller: TunnelController? = nil) async {
        let event = EngineEvent.handshakeCompleted(peer: profile.peers[0].publicKey, at: clock.wallNow)
        await (controller ?? self.controller).consume(event, generation: generation)
    }

    package func replacementController(
        steps: any DaemonStepObserving = UninterruptedDaemonSteps(),
        secureInstall: any SecureInstallChecking = VerifiedSecureInstall(),
        operationLog: (@Sendable (String) -> Void)? = nil,
        operationClock: any DaemonClock? = nil,
        portsTransform: (@Sendable (DaemonPorts) -> DaemonPorts)? = nil,
        interfaces: any NetworkInterfaceClassifying = StaticInterfaceClassifier(),
        repositoryTransform: (@Sendable (any ProfileRepository) -> any ProfileRepository)? = nil,
        policyFactory: (@Sendable (DaemonJournal) throws -> any DaemonPolicyManaging)? = nil,
        underlay: UnderlaySnapshot = ControllerHarness.underlay,
        journalTransform: (@Sendable (DaemonJournal) -> any DaemonJournalling)? = nil,
        executableIdentity: DaemonExecutableIdentity? = nil,
    ) throws -> TunnelController {
        let reopened = try StateDirectory(root: root)
        let reopenedJournal = try DaemonJournal(directory: reopened)
        let freshStore = try DaemonSecretStore(directory: reopened, keyProvider: InMemoryDaemonKeyProvider(key: Self.wrappingKey()))
        let repository = try DirectoryProfileRepository(directory: reopened)
        let freshRegistry = ProfileRegistry(
            repository: repositoryTransform?(repository) ?? repository,
            secrets: freshStore,
            bundles: freshStore,
        )
        let seams = try DaemonPorts(
            engineFactory: ports,
            routes: ports,
            dns: ports,
            policy: policyFactory?(reopenedJournal) ?? ports,
            resolver: ports,
            device: ports,
            verifier: ports,
            reality: ports, selfTest: UnavailableSelfTestProbes(),
        )
        return TunnelController(
            registry: freshRegistry, secureInstall: secureInstall,
            journal: journalTransform?(reopenedJournal) ?? reopenedJournal,
            secrets: freshStore,
            ports: portsTransform?(seams) ?? seams,
            underlay: underlay,
            clock: clock, steps: steps, operationClock: operationClock ?? clock, operationLog: operationLog, interfaces: interfaces,
            executableIdentity: executableIdentity,
        )
    }

    private static func wrappingKey() throws -> SecretBytes {
        try fixtureKey("psk1.key")
    }

    package static func testKey() throws -> SecretBytes {
        try fixtureKey("client1.key")
    }

    private static func fixtureKey(_ name: String) throws -> SecretBytes {
        var data = try FixtureLoader.repository().data("keys/" + name)
        let input = try SecretBytes(wiping: &data)
        let range: Range<Int>? = input.withUnsafeBytes { raw in
            var start = 0
            for end in raw.indices where raw[end] == 10 {
                if start < end, raw[start] != 35 {
                    return start ..< (raw[end - 1] == 13 ? end - 1 : end)
                }
                start = end + 1
            }
            return nil
        }
        guard let range else { throw HostTestError.injected }
        let text = try SecretBytes(copying: input, range: range)
        let key = try PrivateKey(parsing: text, encoding: .base64)
        var bytes = try SecretBytes(zeroedCount: 32)
        try key.encode(into: &bytes)
        return bytes
    }

    package static func bundle() throws -> SecretBundle {
        try bundle(keyFile: "client1.key")
    }

    /// A bundle holding the fixture private key `keyFile` (`client1.key` is the profile's own key).
    package static func bundle(keyFile: String) throws -> SecretBundle {
        let writer = try SecretsWireWriter(privateKey: fixtureKey(keyFile))
        return try SecretsWireLayout.decode(writer.finish())
    }

    /// The public key of the fixture private key `keyFile`.
    package static func publicKey(keyFile: String) throws -> PublicKey {
        try PrivateKey(bytes: fixtureKey(keyFile)).publicKey()
    }

    package static func makeProfile(killSwitch: Bool = true) throws -> TunnelProfile {
        let key = try PrivateKey(bytes: testKey())
        let peerKey = try PrivateKey(bytes: fixtureKey("client2.key"))
        var profile = TunnelProfile(name: "Host fixture")
        profile.interface = try InterfaceConfiguration(
            addresses: [IPAddressRange("10.77.0.2/32")],
            dns: [DNSServer("10.77.0.1")],
            publicKey: key.publicKey(),
        )
        profile.peers = try [PeerConfiguration(
            publicKey: peerKey.publicKey(),
            allowedIPs: [IPAddressRange("0.0.0.0/0")],
            endpoint: Endpoint("peer.example.test:51820"),
        )]
        profile.protection.ipv6Policy = .blockOutside
        // The suite's blocking invariants (teardown gate, NAT states, recovery) run under a kill switch; a new tunnel's
        // default is off (owner decision 20 Dec 2026) and KillSwitchPolicyTests covers that explicitly.
        profile.protection.killSwitch = killSwitch
        return profile
    }
}
