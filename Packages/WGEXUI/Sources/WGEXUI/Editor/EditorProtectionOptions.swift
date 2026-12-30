// SPDX-License-Identifier: MIT
import WGEXCore

/// What the editor's per-tunnel protection switches show and allow (owner decisions of 20 Dec 2026). Kept apart from the
/// views so each rule is testable on any platform.
package extension ProtectionPolicy {
    /// The kill switch switch reads on while the kill switch or always-on lockdown is on: lockdown implies the kill switch.
    var killSwitchSwitchIsOn: Bool {
        killSwitchInForce
    }

    /// The kill switch is not a choice while lockdown forces it.
    var killSwitchSwitchIsEditable: Bool {
        !alwaysOnLockdown
    }

    /// Sets the kill switch as the person chose; a lockdown that forces it on ignores the choice.
    mutating func chooseKillSwitch(_ on: Bool) {
        guard killSwitchSwitchIsEditable else { return }
        killSwitch = on
    }

    /// iPhone and iPad: Force all traffic reads on when the setting, the kill switch or lockdown makes the provider run with
    /// `includeAllNetworks`.
    var forceAllTrafficSwitchIsOn: Bool {
        effectiveIOS.includeAllNetworks
    }

    /// iPhone and iPad: the switch is not a choice while the kill switch or lockdown forces Force all traffic on.
    var forceAllTrafficSwitchIsEditable: Bool {
        !killSwitchInForce
    }
}

package extension ProfileEditorModel {
    /// Changes the DNS policy as the menu does. The domains of Split DNS live inside that choice, so they are put aside when it
    /// is left and come back with it.
    func chooseDNSPolicy(_ policy: DNSPolicy) {
        if case let .split(domains) = draft.protection.dnsPolicy {
            parkedSplitDomains = domains
        }
        if case .split = policy {
            draft.protection.dnsPolicy = .split(parkedSplitDomains)
        } else {
            draft.protection.dnsPolicy = policy
        }
    }
}

/// The copy beside the switches; nil where the platform cannot enforce the option.
package enum EditorProtectionCopy {
    /// Beside the kill switch: it blocks the local network too.
    package static func killSwitchWarning(platform: ProtectionContext.Platform) -> String? {
        ProtectionWarnings.killSwitchTurnedOn(platform: platform)
    }

    /// Beside a Mac kill switch that is on: the network's own resolver stays reachable for a tunnel without DNS servers, and
    /// with System DNS or Split DNS. Nil when the tunnel's servers answer every name.
    package static func systemResolverNote(_ policy: ProtectionPolicy, dnsServers: [String]) -> String? {
        guard policy.killSwitchInForce, dnsServers.isEmpty || policy.dnsPolicy != .tunnelAll else { return nil }
        return MacStrings.killSwitchSystemResolver
    }

    /// The one line under always-on lockdown.
    package static let lockdownSummary = MacStrings.alwaysOnLockdownSummary

    /// Shown under always-on lockdown only while it is on.
    package static func lockdownWarning(platform: ProtectionContext.Platform) -> String? {
        ProtectionWarnings.alwaysOnLockdownTurnedOn(platform: platform)
    }
}

public extension ProfileEditorModel {
    /// The profile this editor saves over `stored`. The app can turn the kill switch on behind an open editor, so a draft
    /// that left it as the editor opened it takes the stored value; a choice made in the editor stands.
    func keepingSavedKillSwitch(_ profile: TunnelProfile, stored: TunnelProfile?) -> TunnelProfile {
        guard let stored, stored.id == profile.id, profile.id == profileID,
              profile.protection.killSwitch == openedKillSwitch else { return profile }
        var kept = profile
        kept.protection.killSwitch = stored.protection.killSwitch
        return kept
    }
}
