// SPDX-License-Identifier: MIT
import Foundation

/// Identifiers of the official WireGuard apps (wireguard-apple, App Store builds). The source tree only has
/// `$(APP_ID_MACOS)` placeholders; these values are the shipped App Store identifiers and must be confirmed against a
/// real install in the lab (docs/design/migration.md, "Open verification items"). The Mac ids were confirmed on macOS 27.2.
public enum OfficialWireGuardIdentity {
    public static let macAppBundleID = "com.wireguard.macos"
    /// `$(APP_ID_MACOS).network-extension` in the upstream project file.
    public static let macProviderBundleID = "com.wireguard.macos.network-extension"
    public static let iosAppBundleID = "com.wireguard.ios"
    public static let iosProviderBundleID = "com.wireguard.ios.network-extension"

    /// Exact match on the list's `(com.wireguard.macos)`, the list's `[VPN:com.wireguard.macos]` tag, or the show block's
    /// `NEProviderBundleIdentifier`. Any one is enough, so a half-read service is still treated as official. A prefix match
    /// would also catch similar-looking identifiers.
    public static func isOfficialMac(_ service: NCService) -> Bool {
        service.kind == .vpn
            && (service.appBundleID == macAppBundleID || service.listTag == macAppBundleID
                || service.providerBundleID == macProviderBundleID)
    }

    /// A VPN service no signal names: no app id, no list tag and no provider id (its `--nc show` failed or carried none). It
    /// may be the official app, so it is never read as "another vendor" or ignored.
    public static func isUnidentifiedVPN(_ service: NCService) -> Bool {
        service.kind == .vpn && service.appBundleID == nil && service.listTag == nil && service.providerBundleID == nil
    }
}

/// What the migration flow concludes about the official WireGuard app, most urgent first.
public enum OfficialWireGuardVerdict: Sendable, Hashable {
    /// At least one official tunnel is connecting, connected, disconnecting or in an unknown state.
    case tunnelActive
    /// No tunnel is up, but an official tunnel has on-demand armed and would re-connect on a network change.
    case onDemandArmed
    /// An official tunnel exists, is down, and its on-demand state could not be read; a VPN service's owner could not be
    /// identified; or the list had lines this parser did not understand. The flow must fall back to the user's confirmation and must not
    /// report "clear".
    case unverified
    /// No official tunnel is up, none is armed, and the evidence was complete.
    case clear
}

/// Result of one scan of the Mac's network services.
public struct MigrationVPNScan: Sendable, Hashable {
    public var verdict: OfficialWireGuardVerdict
    public var activeOfficial: [NCService]
    public var armedOfficial: [NCService]
    public var unverifiedOfficial: [NCService]
    /// Connected or connecting VPN services of other vendors, for "another VPN reappeared" warnings.
    public var otherActiveVPNs: [NCService]
    /// Every official WireGuard tunnel the list shows, in list order and in any state: name and state only are meant to be
    /// read (the settings of another app's tunnel are not readable). Used to account for what a migration left behind.
    public var officialTunnels: [NCService]

    public init(
        verdict: OfficialWireGuardVerdict, activeOfficial: [NCService] = [], armedOfficial: [NCService] = [],
        unverifiedOfficial: [NCService] = [], otherActiveVPNs: [NCService] = [], officialTunnels: [NCService] = [],
    ) {
        self.verdict = verdict; self.activeOfficial = activeOfficial; self.armedOfficial = armedOfficial
        self.unverifiedOfficial = unverifiedOfficial; self.otherActiveVPNs = otherActiveVPNs; self.officialTunnels = officialTunnels
    }
}

public enum OfficialWireGuardDetector {
    /// - Parameters:
    ///   - list: parsed `scutil --nc list`, with `NCService.applying(status:show:)` already applied per official service.
    ///   - ignoredBundleIDs: app or provider ids that are never reported as "other" (for example WGEX's own).
    public static func scan(_ list: NCList, ignoredBundleIDs: Set<String> = []) -> MigrationVPNScan {
        var active: [NCService] = [], armed: [NCService] = [], unverified: [NCService] = [], others: [NCService] = []
        var official: [NCService] = []
        for service in list.services {
            if OfficialWireGuardIdentity.isOfficialMac(service) {
                official.append(service)
                if service.state.mayBeActive { active.append(service) }
                else if service.onDemand == .armed { armed.append(service) }
                else if service.onDemand == .unknown { unverified.append(service) }
            } else if OfficialWireGuardIdentity.isUnidentifiedVPN(service), service.state != .invalid {
                unverified.append(service)
            } else if service.state == .connected || service.state == .connecting, !ignored(service, ignoredBundleIDs) {
                others.append(service)
            }
        }
        let verdict: OfficialWireGuardVerdict = if !active.isEmpty { .tunnelActive }
        else if !armed.isEmpty { .onDemandArmed }
        else if !unverified.isEmpty || list.unrecognisedLineCount > 0 { .unverified }
        else { .clear }
        return MigrationVPNScan(
            verdict: verdict, activeOfficial: active, armedOfficial: armed,
            unverifiedOfficial: unverified, otherActiveVPNs: others, officialTunnels: official,
        )
    }

    private static func ignored(_ service: NCService, _ ids: Set<String>) -> Bool {
        [service.appBundleID, service.providerBundleID].contains { $0.map(ids.contains) ?? false }
    }
}
