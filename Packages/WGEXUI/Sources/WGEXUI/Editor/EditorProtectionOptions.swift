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

    /// iPhone and iPad have one switch, called Kill switch. It reads on when the provider will run with
    /// `includeAllNetworks`, whatever set it: the kill switch, lockdown or the older explicit flag.
    var phoneKillSwitchIsOn: Bool {
        effectiveIOS.includeAllNetworks
    }

    /// iPhone and iPad: the switch is not a choice while always-on lockdown holds it on.
    var phoneKillSwitchIsEditable: Bool {
        !alwaysOnLockdown
    }

    /// iPhone and iPad: sets the switch as the person chose. Off clears the older explicit flag too, so what the switch shows
    /// is what the tunnel does; lockdown ignores the choice.
    mutating func choosePhoneKillSwitch(_ on: Bool) {
        guard phoneKillSwitchIsEditable else { return }
        killSwitch = on
        if !on { ios.includeAllNetworks = false }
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
