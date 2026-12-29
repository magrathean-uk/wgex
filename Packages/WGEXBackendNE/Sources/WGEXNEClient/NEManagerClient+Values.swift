// SPDX-License-Identifier: Apache-2.0 AND MIT

// Adapted from firezone swift/apple FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift at
// 3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7, Apache-2.0
// Copyright Firezone, Inc. Licensed under Apache-2.0; see Vendor/firezone/NOTICE and LICENSE.
import CryptoKit
import Foundation
import WGEXCore

/// Pure values the client derives from what the system reports and from a profile.
extension NEManagerClient {
    public static func status(_ status: VPNStatus, generation: Generation = .initial) -> TunnelStatus {
        var result = TunnelStatus.idle
        result.phase = switch status {
        case .invalid: .failed(.backendUnavailable, blockedByPolicy: false, needsSecrets: false)
        case .disconnected: .idle
        case .connecting: .preparing(generation)
        case .connected: .active(generation)
        case .reasserting: .reasserting(generation, reason: .pathChanged)
        case .disconnecting: .stopping(generation, reason: .userRequested)
        }
        // The system reports a packet tunnel connected only after the provider has said that its start succeeded, which it does
        // once its settings are applied and its engine is up: that is what "protected" means here (docs/protection-semantics.md).
        // Nothing is claimed while a session comes up, and a kill switch that blocks is never claimed.
        result.protection = switch status {
        case .connected: .protected
        case .disconnected, .disconnecting: .unprotected
        case .invalid, .connecting, .reasserting: .unknown
        }
        // Health is not measured here. `.healthy` without a handshake or rates reads "Connected" and no more, where `.idle`
        // would say that no traffic flows.
        if status == .connected {
            result.health.level = .healthy
        }
        return result
    }

    /// What the Log page's Events view keeps of a status change. The system does not say why it reasserts.
    package static func eventKind(_ status: VPNStatus) -> TunnelEvent.Kind {
        switch status {
        case .connected: .protectionChanged(.protected)
        case .disconnected: .protectionChanged(.unprotected)
        case .invalid: .failed(.backendUnavailable)
        case .connecting, .reasserting, .disconnecting: .phaseChanged
        }
    }

    package static func isRunning(_ status: VPNStatus) -> Bool {
        status == .connected || status == .reasserting
    }

    /// Any state but idle: coming up, up, or going down.
    package static func isUp(_ status: VPNStatus) -> Bool {
        status != .disconnected && status != .invalid
    }

    /// Protection flags that only a new connection reads.
    package static func needsNewSession(_ running: VPNManagerRecord, _ desired: VPNManagerRecord) -> Bool {
        running.configuration.ios != desired.configuration.ios || running.configuration.enforceRoutes != desired.configuration.enforceRoutes
    }

    package static func isCancellation(_ error: any Error) -> Bool {
        error is CancellationError || (error as? TunnelError) == .cancelled
    }

    /// The manager reported at launch is the one furthest up, never simply the first listed.
    package static func preferred(_ records: [VPNManagerRecord]) -> VPNManagerRecord? {
        let rank: [VPNStatus: Int] = [.connected: 0, .reasserting: 1, .connecting: 2, .disconnecting: 3]
        return records.compactMap { record in rank[record.status].map { (rank: $0, record: record) } }
            .min { ($0.rank, $0.record.id.uuidString) < ($1.rank, $1.record.id.uuidString) }?.record
    }

    package static func map(_ error: any Error) -> TunnelError {
        (error as? TunnelError) ?? (error is CancellationError ? .cancelled : .backendUnavailable)
    }

    /// Digest of the profile fields the provider reads when it starts or reloads, its exclusions included. Name, on-demand
    /// rules, Mac options, retained import text and timestamps are left out: none of them reaches a running tunnel. Secrets
    /// appear only as Keychain references, and unordered maps are sorted so the digest is stable across launches.
    package static func profileRevision(_ profile: TunnelProfile) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        func sorted(_ map: [some Encodable & Hashable: SecretRef]) -> [[Data]] {
            map.compactMap { key, value -> [Data]? in
                guard let encodedKey = try? encoder.encode(key), let encodedValue = try? encoder.encode(value) else { return nil }
                return [encodedKey, encodedValue]
            }
            .sorted { $0[0].lexicographicallyPrecedes($1[0]) }
        }
        let applied = AppliedProfile(
            schemaVersion: profile.schemaVersion, interface: profile.interface, peers: profile.peers,
            privateKey: profile.secrets.privateKey, presharedKeys: sorted(profile.secrets.presharedKeys),
            carrierCredentials: sorted(profile.secrets.carrierCredentials), transport: profile.transport,
            protection: profile.protection,
            // Left out while empty, so a tunnel without exclusions keeps the digest it was saved with.
            exclusions: profile.exclusions.isEmpty ? nil : profile.exclusions,
        )
        let data = (try? encoder.encode(applied)) ?? Data()
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

/// What `followOnDemandRules` did with a tunnel's saved rules.
public enum OnDemandOutcome: Sendable, Equatable {
    /// The manager follows its saved rules now: armed when it has any, disarmed otherwise.
    case followed
    /// The rules are saved, but another WGEX tunnel is up or armed, or another VPN was selected while they were being saved. iOS
    /// enables one VPN configuration at a time, so enabling this one would switch the other off: it is enabled when this tunnel
    /// is next started.
    case waitsForStart
}

/// What `stopTunnel` reports beside the stop itself.
public enum StopOutcome: Sendable, Equatable {
    /// On-demand was turned off before the tunnel was asked to stop.
    case stopped
    /// The settings could not be read, so on-demand was not turned off: the tunnel was asked to stop, but the saved
    /// on-demand rules may bring it back.
    case onDemandMayRestart
}

/// One saved tunnel configuration and whether its tunnel is idle, as read together by `savedTunnels()`.
public struct SavedTunnel: Sendable, Equatable {
    public let profileID: UUID
    public let configuration: ProtocolConfiguration
    public let isIdle: Bool
}

private struct AppliedProfile: Encodable {
    let schemaVersion: Int
    let interface: InterfaceConfiguration
    let peers: [PeerConfiguration]
    let privateKey: SecretRef
    let presharedKeys: [[Data]]
    let carrierCredentials: [[Data]]
    let transport: TransportPolicy
    let protection: ProtectionPolicy
    let exclusions: TunnelExclusions?
}
