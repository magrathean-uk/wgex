// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol

package extension TunnelProfile {
    /// Whether the service installs this profile's DNS servers while it is connected. Under System DNS it installs none, even
    /// when the configuration lists servers. The one answer for the start, the registry and the status.
    var installsTunnelDNS: Bool {
        protection.dnsPolicy != .systemDefault && !interface.dns.isEmpty
    }
}

public extension TunnelController {
    /// Profiles without DNS servers or with System DNS leave DNS unchanged; configured tunnel DNS still needs applied evidence.
    /// Applying this at the XPC boundary covers status replies and every pushed heartbeat without
    /// changing the controller's blocking policy or the unrelated lifecycle implementation.
    func qualifyStatus(_ status: TunnelStatus, profileID: UUID?) async -> QualifiedDaemonStatus {
        let epoch = generation
        let id = profileID ?? intended?.profileID
        guard let id else {
            if status.protection == .protected {
                var unknown = status; unknown.protection = .unknown; unknown.protectionNote = .dnsUnverified
                unknown.systemDNSRoute = nil
                return QualifiedDaemonStatus(status: unknown, reasons: [.dnsUnverified])
            }
            return QualifiedDaemonStatus(status: status, reasons: [])
        }
        let configuredDNS = await registry.cachedDNSConfigured(id)
        let appliedDNS = journal.snapshot().resources.contains {
            $0.generation == epoch && $0.dnsKey != nil && $0.dns?.servers.isEmpty == false
        }
        let requiresAppliedDNS = status.protection == .protected
        guard generation == epoch, let configuredDNS,
              !requiresAppliedDNS || (intended?.profileID == id && (configuredDNS == appliedDNS))
        else {
            var qualified = status
            qualified.systemDNSRoute = nil // Unverified DNS makes no route claim either.
            if qualified.protectionNote == nil {
                qualified.protectionNote = .dnsUnverified
            }
            if qualified.protection == .protected {
                qualified.protection = .unknown
            }
            return QualifiedDaemonStatus(status: qualified, reasons: [.dnsUnverified])
        }
        return QualifiedDaemonStatus(status: status, reasons: [])
    }
}
