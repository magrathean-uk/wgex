// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

import SwiftUI
import WGEXCore

/// The editor's Protection section: IPv6 and DNS policy, the per-tunnel kill switch, always-on lockdown (advanced), and on
/// iPhone and iPad the flags that stay apart from it.
extension ProfileEditorForm {
    internal var protectionSection: some View {
        editorSection(EditorStrings.protection) {
            pickerRow(EditorStrings.ipv6) {
                Picker(EditorStrings.ipv6, selection: $model.draft.protection.ipv6Policy) {
                    Text(EditorStrings.tunnelIPv6).tag(IPv6Policy.tunnel)
                    Text(EditorStrings.blockIPv6).tag(IPv6Policy.blockOutside)
                    Text(EditorStrings.allowIPv6).tag(IPv6Policy.allowOutside)
                }.wgexControl(.editor, "ipv6", label: EditorStrings.ipv6)
            }
            EditorFieldBadge(model: model, field: .ipv6Policy)
            pickerRow(EditorStrings.dnsPolicy) {
                Picker(EditorStrings.dnsPolicy, selection: dnsSelection) {
                    Text(EditorStrings.tunnelDNS).tag(0)
                    Text(EditorStrings.splitDNS).tag(1)
                    Text(EditorStrings.systemDNS).tag(2)
                }.wgexControl(.editor, "dnsPolicy", label: EditorStrings.dnsPolicy)
            }
            if case .split = model.draft.protection.dnsPolicy {
                splitDomainsField
            }
            EditorFieldBadge(model: model, field: .dnsPolicy)
            #if os(iOS)
                iosFlagRows
            #elseif !os(tvOS)
                killSwitchRows
            #endif
            #if os(iOS)
                iosOptionRows
            #elseif os(tvOS)
                Toggle(EditorStrings.allowLAN, isOn: $model.draft.protection.tv.allowLAN).wgexControl(
                    .editor,
                    "allowLAN",
                    label: EditorStrings.allowLAN,
                )
                Text(UserStrings.tvProtection).font(.caption)
            #endif
        }
    }

    #if os(macOS)
        /// The kill switch, off by default for a new tunnel, with the warning that the local network is blocked too. It reads
        /// on, and is not a choice, while always-on lockdown implies it.
        @ViewBuilder private var killSwitchRows: some View {
            Toggle(MacStrings.killSwitchOption, isOn: Binding(
                get: { model.draft.protection.killSwitchSwitchIsOn },
                set: { model.draft.protection.chooseKillSwitch($0) },
            ))
            .disabled(!model.draft.protection.killSwitchSwitchIsEditable)
            .wgexControl(.editor, "killSwitch", label: MacStrings.killSwitchOption)
            if let warning = EditorProtectionCopy.killSwitchWarning(platform: .current) {
                EditorMessage(warning, tone: .note)
            }
        }
    #endif

    #if os(iOS)
        /// The one switch, called Kill switch: on when the provider will block traffic outside the tunnel, whatever set it. It
        /// can be turned off again here; only always-on lockdown holds it, and the caption says so. Turning it on asks first.
        @ViewBuilder private var iosFlagRows: some View {
            Toggle(EditorStrings.killSwitch, isOn: Binding(get: { model.draft.protection.phoneKillSwitchIsOn }, set: {
                if $0 {
                    confirmsKillSwitch = true
                } else {
                    model.draft.protection.choosePhoneKillSwitch(false)
                }
            }))
            .disabled(!model.draft.protection.phoneKillSwitchIsEditable)
            .wgexControl(.editor, "killSwitch", label: EditorStrings.killSwitch)
            if !model.draft.protection.phoneKillSwitchIsEditable {
                EditorMessage(PlatformStrings.killSwitchHeldByLockdown, tone: .note)
            } else if let warning = EditorProtectionCopy.killSwitchWarning(platform: .iOS) {
                EditorMessage(warning, tone: .note)
            }
        }

        /// What stays apart from the kill switch. The local network is blocked with it, so Allow local network reads off and says why.
        @ViewBuilder private var iosOptionRows: some View {
            Toggle(EditorStrings.allowLAN, isOn: Binding(
                get: { model.draft.protection.effectiveIOS.excludeLocalNetworks },
                set: { model.draft.protection.ios.excludeLocalNetworks = $0 },
            ))
            .disabled(model.draft.protection.effectiveIOS.includeAllNetworks)
            .wgexControl(.editor, "allowLAN", label: EditorStrings.allowLAN)
            if model.draft.protection.effectiveIOS.includeAllNetworks {
                EditorMessage(PlatformStrings.localNetworkHeldByKillSwitch, tone: .note)
            }
            Toggle(EditorStrings.cellular, isOn: $model.draft.protection.ios.excludeCellularServices)
                .wgexControl(.editor, "cellular", label: EditorStrings.cellular)
            Toggle(EditorStrings.apns, isOn: $model.draft.protection.ios.excludeAPNs)
                .wgexControl(.editor, "apns", label: EditorStrings.apns)
            Toggle(EditorStrings.communication, isOn: $model.draft.protection.ios.excludeDeviceCommunication)
                .wgexControl(.editor, "communication", label: EditorStrings.communication)
            EditorMessage(EditorStrings.exclusions, tone: .note)
        }
    #endif

    #if !os(tvOS)
        /// Always-on lockdown, an advanced option, off by default: one line says what it does, and the warning that the local
        /// network goes too joins it while the option is on.
        @ViewBuilder internal var lockdownRows: some View {
            Toggle(MacStrings.alwaysOnLockdown, isOn: $model.draft.protection.alwaysOnLockdown)
                .wgexControl(.editor, "alwaysOnLockdown", label: MacStrings.alwaysOnLockdown)
            EditorMessage(EditorProtectionCopy.lockdownSummary, tone: .note)
            if model.draft.protection.alwaysOnLockdown,
               let warning = EditorProtectionCopy.lockdownWarning(platform: .current)
            {
                EditorMessage(warning, tone: .note)
            }
        }
    #endif

    @ViewBuilder internal var splitDomainsField: some View {
        let field = TextField(EditorStrings.splitDomains, text: splitDomains).wgexControl(
            .editor,
            "splitDomains",
            label: EditorStrings.splitDomains,
        )
        #if os(iOS)
            IOSFieldRow { field } label: { Text(EditorStrings.splitDomains) }
        #else
            field
        #endif
    }

    private var dnsSelection: Binding<Int> {
        Binding(get: {
            switch model.draft.protection.dnsPolicy { case .tunnelAll: 0; case .split: 1; case .systemDefault: 2 }
        }, set: {
            switch $0 { case 1: model.draft.protection.dnsPolicy = .split([])
            case 2: model.draft.protection.dnsPolicy = .systemDefault
            default: model.draft.protection.dnsPolicy = .tunnelAll }
        })
    }

    private var splitDomains: Binding<String> {
        Binding(get: {
            if case let .split(domains) = model.draft.protection.dnsPolicy {
                return domains.joined(separator: ", ")
            }
            return ""
        }, set: { model.draft.protection.dnsPolicy = .split(ProfileEditorModel.parts($0)) })
    }
}
