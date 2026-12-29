// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXProfileStore

/// Pure app composition, injectable without constructing XPC, Keychain or a service controller.
/// The guard also covers settings operations, not just the initial handshake.
public struct MacDaemonComposition: Sendable {
    public let client: DaemonClient
    private let systemOperationsPermitted: Bool
    private let authorizeSecureInstall: @Sendable () async throws -> any SecureInstallGrant

    public init(
        transport: any XPCTransport, clientVersion: String, clientBuild: Int,
        secretStore: any SecretStore, systemOperationsPermitted: Bool,
        authorizeSecureInstall: @escaping @Sendable () async throws
            -> any SecureInstallGrant = { throw DaemonError.notAuthorised(.adminRightRequired) },
    ) {
        // Compatibility is independent of the currently shipped application build.
        client = DaemonClient(
            transport: transport, clientVersion: clientVersion, clientBuild: clientBuild,
            minimumDaemonBuild: ProtocolCompatibility.minimumDaemonBuild, secretStore: secretStore, surfaceVisible: false,
        )
        self.systemOperationsPermitted = systemOperationsPermitted
        self.authorizeSecureInstall = authorizeSecureInstall
    }

    public func start(profiles: [TunnelProfile]) async throws {
        try checkGuard()
        for profile in profiles {
            // Unsupported legacy references must not suppress daemon reachability.
            try? await registerSecretReferences(profile)
        }
        try await refreshDaemon()
    }

    /// Profiles written by the import transaction retain the SecretID UUID in daemonStore refs.
    /// Opaque legacy Keychain persistent refs cannot be reconstructed as SecretStore accounts.
    public func registerSecretReferences(_ profile: TunnelProfile) async throws {
        func account(_ reference: SecretRef, kind: SecretID.Kind) throws -> SecretID {
            guard case let .daemonStore(id) = reference else { throw TunnelError.secretsUnavailable }
            return SecretID(profileID: profile.id, kind: kind, id: id)
        }
        let references = try AppSecretReferences(
            privateKey: account(profile.secrets.privateKey, kind: .privateKey),
            presharedKeys: profile.secrets.presharedKeys.mapValues { try account($0, kind: .presharedKey) },
            carrierCredentials: profile.secrets.carrierCredentials.mapValues { try account($0, kind: .carrierCredential) },
        )
        await client.setSecretReferences(references, for: profile.id)
    }

    /// M04-T34: the connection whose secure install the daemon reports verified, read on it alone; nil when there is none.
    /// A recovery pass is tied to it, so a reconnect between the check and an install never reaches a replacement daemon.
    public func verifiedConnection() async throws -> Int? {
        try checkGuard()
        return try await client.verifiedConnection()
    }

    /// M04-T34: installs a saved tunnel the daemon lost, binding its secret references as a save does, only while the daemon
    /// still lacks it and only on `connection`. A registration installed meanwhile is never overwritten. True when sent.
    /// `replacing`: the daemon has not taken the tunnel's last save, so an older registration is replaced.
    public func installMissing(_ profile: TunnelProfile, onConnection connection: Int, replacing: Bool = false) async throws -> Bool {
        try checkGuard()
        try await registerSecretReferences(profile)
        return try await client.installMissing(profile, onConnection: connection, replacing: replacing)
    }

    /// What an install alone does not carry: a tunnel set to start before login gets its start-up choice again (a reinstalled
    /// daemon has none), and one that starts without the app gets its current keys. All of it on `connection`, the one that took
    /// the install. It throws when any part is not known to be done, so that the caller keeps the tunnel for the next pass.
    public func restoreAutomaticStart(_ profile: TunnelProfile, onConnection connection: Int) async throws {
        try checkGuard()
        if try await client.armedProfileID(onConnection: connection) == profile.id {
            try await client.armOnDemand(profile.id, onConnection: connection)
        }
        if profile.macOptions.startBeforeLogin {
            try await client.setStartBeforeLogin(profile.id, enabled: true, onConnection: connection)
        }
    }

    @discardableResult
    public func refreshDaemon() async throws -> Bool {
        try checkGuard()
        _ = try await client.connect()
        return true
    }

    /// Queries install evidence without requesting an administrative grant.
    public func secureInstallStatus() async throws -> SecureInstallState {
        try checkGuard()
        let report = try await client.secureInstallStatus()
        if report.state == .verified, await (try? client.statusTelemetry().uninstall).map({ $0.completed && !$0.relaunched }) == true {
            return .needsAttention(.serviceNotVerified)
        }
        return Self.installState(report)
    }

    public func secureInstall() async throws -> SecureInstallState {
        try checkGuard()
        let initial = try await client.secureInstallStatus()
        // Ownership, ACL, mode and wrapping-key faults are repairable; never raise an admin prompt for a
        // bundle outside /Applications or one whose identity the daemon rejected.
        let repairable: Bool = if case let .needsAttention(reason) = initial.state {
            [.notRootOwned, .bundleWritable, .aclWritable, .wrappingKeyUnavailable, .wrappingKeyRepairFailed].contains(reason)
        } else if initial.state == .verified {
            await (try? client.statusTelemetry().uninstall).map { $0.completed && !$0.relaunched } == true
        } else {
            false
        }
        guard repairable else { return Self.installState(initial) }
        // The grant stays alive until the daemon has verified the external form and replied.
        let grant = try await authorizeSecureInstall()
        let repaired = try await client.performSecureInstall(authorization: grant.externalForm)
        withExtendedLifetime(grant) {}
        return Self.installState(repaired)
    }

    public static func installState(_ report: SecureInstallReport) -> SecureInstallState {
        switch report.state {
        case .verified: .verified
        case .inProgress: .checking
        case .needsAttention(.notInApplications): .needsAttention(.notInApplications)
        case .needsAttention(.bundleWritable), .needsAttention(.notRootOwned), .needsAttention(.aclWritable),
             .needsAttention(.wrappingKeyUnavailable), .needsAttention(.wrappingKeyRepairFailed): .needsAttention(.bundleWritable)
        case .needsAttention: .needsAttention(.serviceNotVerified)
        }
    }

    /// Explicit user action: obtain the admin right and hold it through daemon preparation. Returns once the new service
    /// answered, or once macOS asks the user to allow it (`changed` reported `.needsApproval`).
    public func finishUpdate(
        service: any ServiceControlling,
        changed: @escaping @Sendable (UpdateHandoffState) async -> Void,
    ) async throws {
        try checkGuard()
        let grant = try await authorizeSecureInstall()
        let outcome = try await DaemonUpdateHandoff.run(
            client: client,
            service: service,
            currentBuild: client.clientBuild,
            grant: grant,
            changed: changed,
        )
        // The new service starts only once the user has allowed it; the app's approval watch connects to it then.
        guard outcome == .ready else { return }
        let hello = try await client.connect()
        guard await hello.daemonBuild == client.clientBuild else { throw DaemonError.disconnected }
    }

    public func saveStartup(_ profile: TunnelProfile, options: MacProfileOptions) async throws {
        try checkGuard()
        try await registerSecretReferences(profile)
        // Register the current document; boot intent changes only after the dedicated request succeeds.
        try await client.install(profile)
        try await client.setStartBeforeLogin(profile.id, enabled: options.startBeforeLogin)
    }

    /// "Run anyway": pins consent to the exact hook text of `profile`. The daemon must hold that text first, so the current
    /// document is installed; then the admin right is obtained (the same prompt as other privileged actions) and held until the
    /// daemon has replied. The daemon takes the text from its own installed copy and refuses a hash that is not that text's.
    public func grantHooksConsent(_ profile: TunnelProfile) async throws {
        try checkGuard()
        guard let hash = profile.hooksConsentHash else { throw DaemonError.malformedMessage }
        try await registerSecretReferences(profile)
        try await client.install(profile)
        let grant = try await authorizeSecureInstall()
        defer { withExtendedLifetime(grant) {} }
        let request = Request.setHooksConsent(profileID: profile.id, hash: hash)
        guard case .ok = try await client.request(request, authorization: grant.externalForm) else { throw DaemonError.malformedMessage }
    }

    /// Withdraws consent; needs no admin right.
    public func revokeHooksConsent(_ id: UUID) async throws {
        try checkGuard()
        guard case .ok = try await client.request(.setHooksConsent(profileID: id, hash: nil)) else { throw DaemonError.malformedMessage }
    }

    /// The hash the daemon currently holds consent for: nil when none, or when the installed hook text changed since.
    public func hooksConsent(_ id: UUID) async throws -> String? {
        try checkGuard()
        guard case let .hooksConsent(hash) = try await client.request(.hooksConsent(profileID: id)) else {
            throw DaemonError.malformedMessage
        }
        return hash
    }

    public func openCaptiveWindow(seconds: Int) async throws {
        try checkGuard()
        try await expectOK(.openCaptiveWindow(seconds: seconds))
    }

    /// Asks for the one extension of the open sign-in window; the service refuses when none is open or it was extended.
    public func extendCaptiveWindow(seconds: Int) async throws {
        try checkGuard()
        try await expectOK(.extendCaptiveWindow(seconds: seconds))
    }

    public func closeCaptiveWindow() async throws {
        try checkGuard()
        try await expectOK(.closeCaptiveWindow)
    }

    private func expectOK(_ request: Request) async throws {
        guard case .ok = try await client.request(request) else { throw DaemonError.malformedMessage }
    }

    private func checkGuard() throws {
        guard systemOperationsPermitted else { throw ServiceError.hostGuard }
    }
}
