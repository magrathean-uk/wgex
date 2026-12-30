// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// M04-T34: the recovery install after a reinstall, tied to one verified connection.
public extension DaemonClient {
    /// M04-T34 (a reinstall after an uninstall that kept the tunnels): sends `profile` only while the daemon has no
    /// registration of it, and only on `connection` (see `verifiedConnection`). Nothing here reconnects and the install
    /// expects no revision, so neither a replacement daemon nor a registration installed meanwhile is ever written. True
    /// when it was installed; false when the daemon has it.
    ///
    /// `replacing`: the app knows that the daemon has not taken the tunnel's last save, so an older registration is replaced as
    /// a save would replace it. One that another client changed since this client last read it is a conflict, as in a save.
    func installMissing(_ profile: TunnelProfile, onConnection connection: Int, replacing: Bool = false) async throws -> Bool {
        guard case let .profileRevision(current) = try await exchange(.profileRevision(profile.id), on: connection) else {
            throw DaemonError.malformedMessage
        }
        if let current {
            guard replacing else { return false }
            guard !conflictedProfiles.contains(profile.id), revisions[profile.id] ?? current == current else {
                conflictedProfiles.insert(profile.id)
                throw DaemonError.tunnel(.revisionConflict)
            }
        } else {
            // A cached revision of the registration the daemon lost would turn the next save into a conflict.
            revisions[profile.id] = nil; conflictedProfiles.remove(profile.id)
        }
        let document = daemonDocument(profile)
        switch try await exchange(.installProfileCAS(document, expectedRevision: current), on: connection) {
        case let .profileRevision(revision?):
            revisions[profile.id] = revision
            daemonDocuments[profile.id] = document
            return true
        case .profileRevisionConflict:
            guard replacing else { return false } // Installed meanwhile; it is left as it is.
            conflictedProfiles.insert(profile.id)
            throw DaemonError.tunnel(.revisionConflict)
        default: throw DaemonError.malformedMessage
        }
    }

    /// M04-T34: reads the secure install on the current connection only. The connection it verified, or nil when the
    /// daemon is not connected or not verified; a recovery pass is tied to it.
    func verifiedConnection() async throws -> Int? {
        guard connected else { return nil }
        let connection = epoch
        guard case let .secureInstall(report) = try await exchange(.secureInstallStatus, on: connection) else {
            throw DaemonError.malformedMessage
        }
        return report.state == .verified ? connection : nil
    }

    /// The tunnel on-demand is armed for, read on `connection` only; nil when it is armed for none, or when the service hides
    /// another user's status, which shows no tunnel of this one. Every other failure is thrown: it says nothing about what is armed.
    func armedProfileID(onConnection connection: Int) async throws -> UUID? {
        do {
            guard case let .status(status) = try await exchange(.status, on: connection) else { throw DaemonError.malformedMessage }
            return status.onDemand?.armedProfileID
        } catch DaemonError.notAuthorised(.notOwner) { return nil }
    }

    /// One exchange on `connection`, never on a reconnected one; nil is whatever connection there is.
    package func exchange(_ request: Request, on connection: Int?, secrets: Data? = nil) async throws -> Reply {
        guard let connection else { return try await exchange(request, secrets: secrets) }
        guard connected, epoch == connection else { throw DaemonError.disconnected }
        let reply = try await exchange(request, secrets: secrets)
        guard connected, epoch == connection else { throw DaemonError.disconnected }
        return reply
    }
}
