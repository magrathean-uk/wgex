// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// IPv6 and DNS policy and the tunnel's own kill switch, as in the shared editor's Protection section (the iPhone and TV
    /// toggles do not apply). The kill switch is off for a new tunnel and its warning, that the local network is blocked too,
    /// sits under the switch. Always-on lockdown is the advanced option in the Advanced group (``MacTunnelLockdownRow``).
    package struct MacTunnelProtectionSection: View {
        @Bindable package var model: ProfileEditorModel

        package var body: some View {
            Section(MacStrings.protection) {
                MacCaptionedRow(model: model, field: .ipv6Policy) {
                    ipv6Row
                }
                MacCaptionedRow(model: model, field: .dnsPolicy) {
                    dnsPolicyRow
                }
                killSwitchRow
                if case .split = model.draft.protection.dnsPolicy {
                    MacFieldRow {
                        TextField(EditorStrings.splitDomains, text: splitDomains, prompt: MacEditField.prompt(EditorStrings.splitDomains))
                            .autocorrectionDisabled().lineLimit(1)
                            .wgexControl(.editor, "splitDomains", label: EditorStrings.splitDomains)
                    } label: {
                        Text(EditorStrings.splitDomains).lineLimit(1)
                    }
                }
            }
        }

        private var killSwitchRow: some View {
            VStack(alignment: .leading, spacing: 2) {
                MacSwitchRow(MacStrings.killSwitchOption) {
                    Toggle(MacStrings.killSwitchOption, isOn: Binding(
                        get: { model.draft.protection.killSwitchSwitchIsOn },
                        set: { model.draft.protection.chooseKillSwitch($0) },
                    ))
                    .disabled(!model.draft.protection.killSwitchSwitchIsEditable)
                    .wgexControl(.editor, "killSwitch", label: MacStrings.killSwitchOption)
                }
                if let warning = EditorProtectionCopy.killSwitchWarning(platform: .mac) {
                    MacRowCaption(warning, tone: .caution)
                }
                if let note = EditorProtectionCopy.systemResolverNote(
                    model.draft.protection, dnsServers: ProfileEditorModel.parts(model.draft.dns),
                ) {
                    MacRowCaption(note, tone: .caution)
                }
            }
        }

        private var ipv6Row: some View {
            MacControlRow {
                Picker(EditorStrings.ipv6, selection: $model.draft.protection.ipv6Policy) {
                    Text(EditorStrings.tunnelIPv6).tag(IPv6Policy.tunnel)
                    Text(EditorStrings.blockIPv6).tag(IPv6Policy.blockOutside)
                    Text(EditorStrings.allowIPv6).tag(IPv6Policy.allowOutside)
                }.labelsHidden().fixedSize().wgexControl(.editor, "ipv6", label: EditorStrings.ipv6)
            } label: {
                Text(EditorStrings.ipv6).lineLimit(1)
            }
        }

        private var dnsPolicyRow: some View {
            MacControlRow {
                Picker(EditorStrings.dnsPolicy, selection: dnsSelection) {
                    Text(EditorStrings.tunnelDNS).tag(0)
                    Text(EditorStrings.splitDNS).tag(1)
                    Text(EditorStrings.systemDNS).tag(2)
                }.labelsHidden().fixedSize().wgexControl(.editor, "dnsPolicy", label: EditorStrings.dnsPolicy)
            } label: {
                Text(EditorStrings.dnsPolicy).lineLimit(1)
            }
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

    /// Always-on lockdown, an advanced option that is off by default: one line says what it does, and the warning that the local
    /// network goes too joins it while it is on.
    package struct MacTunnelLockdownRow: View {
        @Bindable package var model: ProfileEditorModel

        package var body: some View {
            VStack(alignment: .leading, spacing: 2) {
                MacSwitchRow(MacStrings.alwaysOnLockdown) {
                    Toggle(MacStrings.alwaysOnLockdown, isOn: $model.draft.protection.alwaysOnLockdown)
                        .wgexControl(.editor, "alwaysOnLockdown", label: MacStrings.alwaysOnLockdown)
                }
                MacRowCaption(EditorProtectionCopy.lockdownSummary)
                if model.draft.protection.alwaysOnLockdown,
                   let warning = EditorProtectionCopy.lockdownWarning(platform: .mac)
                {
                    MacRowCaption(warning, tone: .caution)
                }
            }
        }
    }
#endif
