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
    func installMissing(_ profile: TunnelProfile, onConnection connection: Int) async throws -> Bool {
        guard case let .profileRevision(current) = try await exchange(.profileRevision(profile.id), on: connection) else {
            throw DaemonError.malformedMessage
        }
        guard current == nil else { return false }
        // A cached revision of the registration the daemon lost would turn the next save into a conflict.
        revisions[profile.id] = nil; conflictedProfiles.remove(profile.id)
        let document = daemonDocument(profile)
        switch try await exchange(.installProfileCAS(document, expectedRevision: nil), on: connection) {
        case let .profileRevision(revision?):
            revisions[profile.id] = revision
            daemonDocuments[profile.id] = document
            return true
        case .profileRevisionConflict: return false // Installed meanwhile; it is left as it is.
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

    /// One exchange on `connection`, never on a reconnected one.
    package func exchange(_ request: Request, on connection: Int) async throws -> Reply {
        guard connected, epoch == connection else { throw DaemonError.disconnected }
        let reply = try await exchange(request)
        guard connected, epoch == connection else { throw DaemonError.disconnected }
        return reply
    }
}
