// SPDX-License-Identifier: Apache-2.0 AND MIT

// Adapted from firezone swift/apple FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift at
// 3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7, Apache-2.0
// Copyright Firezone, Inc. Licensed under Apache-2.0; see Vendor/firezone/NOTICE and LICENSE.
import Foundation
import WGEXCore

public enum VPNStatus: String, Codable, Sendable, CaseIterable {
    case invalid, disconnected, connecting, connected, reasserting, disconnecting
}

/// Immutable copies cross the system boundary; a failed mutated NE object is discarded by reload.
public struct VPNManagerRecord: Sendable, Hashable {
    public let id: UUID
    public var configuration: ProtocolConfiguration
    public var name: String
    public var isEnabled: Bool
    public var isOnDemandEnabled: Bool
    public var status: VPNStatus
    /// Secret-free digest of the profile fields the running tunnel uses; nil for a manager saved before it existed.
    public var profileRevision: String?

    public init(
        id: UUID = UUID(), configuration: ProtocolConfiguration, name: String,
        isEnabled: Bool = true, isOnDemandEnabled: Bool = false, status: VPNStatus = .disconnected, profileRevision: String? = nil,
    ) {
        self.id = id; self.configuration = configuration; self.name = name
        self.isEnabled = isEnabled; self.isOnDemandEnabled = isOnDemandEnabled; self.status = status
        self.profileRevision = profileRevision
    }

    /// `current` with this record's configuration, name and revision; whether it is enabled and armed stays as `current` has it.
    /// `old` is the record this one was made to replace. When `current` holds neither what that one held nor what this one holds
    /// (a save reported as failed can have landed), someone else changed it: a conflict, so that the change is not overwritten.
    package func replacing(_ old: VPNManagerRecord?, in current: VPNManagerRecord?) throws -> VPNManagerRecord {
        guard let current else { return self }
        guard [old, self].contains(where: {
            $0?.configuration == current.configuration && $0?.profileRevision == current.profileRevision
        }) else { throw TunnelError.revisionConflict }
        var result = current
        result.configuration = configuration; result.name = name; result.profileRevision = profileRevision
        return result
    }

    /// A manager whose tunnel is up or coming up.
    package static func isLive(_ status: VPNStatus) -> Bool {
        status == .connecting || status == .connected || status == .reasserting
    }
}

public struct VPNStatusEvent: Sendable {
    public let managerID: UUID
    public let sequence: UInt64
    public let status: VPNStatus

    public init(managerID: UUID, sequence: UInt64, status: VPNStatus) {
        self.managerID = managerID; self.sequence = sequence; self.status = status
    }
}

/// No system implementation is constructed implicitly. Tests supply an in-memory actor.
public protocol VPNManagerSystem: Sendable {
    func loadAll() async throws -> [VPNManagerRecord]
    func save(_ record: VPNManagerRecord) async throws
    func remove(_ id: UUID) async throws
    func start(_ id: UUID, transport: UUID?) async throws
    /// Asks the system to stop the manager's session and returns once that session has ended, judged by `StopObservation`; an
    /// armed on-demand rule may have started the next one by then. Throws `.timedOut` when it has not ended in ten seconds.
    func stop(_ id: UUID) async throws
    /// Starts a manager whose session `stop` has confirmed ended, unless on-demand has already begun the next one, which reads
    /// the same saved configuration, and returns only once the system reports it connected after this call, judged by
    /// `StartObservation`. The waiter is armed and the current status read in the same isolated step as the start request, so a
    /// connection faster than any status event is never missed, and it never depends on `statusEvents()`. Throws
    /// `TunnelError.cancelled` when the manager no longer carries `revision` (a newer save superseded the edit) or the caller
    /// is cancelled, the start request's own error when it is refused, and any other error when the manager went down again
    /// after this start. No timer ends it.
    func startConfirmed(_ id: UUID, revision: String?) async throws
    func statusEvents() async -> AsyncStream<VPNStatusEvent>
    func sendProviderMessage(_ id: UUID, data: Data) async throws -> Data
    /// Why the manager's last connection ended, as a category; nil when it ended without an error (a stop) or the system
    /// cannot say. Never carries text from the error.
    func lastDisconnectReason(_ id: UUID) async -> TunnelError?
    /// The system's connected date of the manager's current connection; nil when it is not connected or unknown.
    func connectedDate(_ id: UUID) async -> Date?
}

public extension VPNManagerSystem {
    func lastDisconnectReason(_: UUID) async -> TunnelError? {
        nil
    }

    func connectedDate(_: UUID) async -> Date? {
        nil
    }
}

/// How a restart's confirmation reads each status of the restarted manager from its start request on. Connected
/// confirms it. A manager that has been seen coming up (or going down) since the start and is then disconnected has
/// failed; a disconnected status before that is the stopped manager the start began from, not a failure. Invalid means
/// the configuration is gone, so the start cannot succeed. Reasserting alone is never proof of the restart.
package struct StartObservation: Sendable {
    package enum Outcome: Sendable, Equatable {
        case connected, failed
    }

    private var wentUp = false

    package init() {}

    package mutating func observe(_ status: VPNStatus) -> Outcome? {
        switch status {
        case .connected: return .connected
        case .invalid: return .failed
        case .disconnected: return wentUp ? .failed : nil
        case .connecting, .reasserting, .disconnecting:
            wentUp = true
            return nil
        }
    }
}

/// Whether the session that ran when the stop was requested has ended, from each status the manager reports since. Down is the
/// plain case. With on-demand armed the system may begin the next session at once, and a status is read only when a
/// notification arrives, so the disconnected state can be missed: a manager that connects after it was seen disconnecting, or
/// goes back to connecting after it was up, is in a new session too, as an established session only ever reasserts.
package struct StopObservation: Sendable {
    private var wasUp = false
    private var wasLeaving = false

    package init() {}

    /// True once the session has ended.
    package mutating func observe(_ status: VPNStatus) -> Bool {
        switch status {
        case .disconnected, .invalid: return true
        case .disconnecting:
            wasLeaving = true
            return false
        case .connected, .reasserting:
            wasUp = true
            return wasLeaving
        case .connecting: return wasUp || wasLeaving
        }
    }
}
