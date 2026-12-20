// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI
    import WGEXCore

    extension ProfileEditorForm {
        package var macSection: some View {
            Section(EditorStrings.macOptions) {
                Toggle(EditorStrings.boot, isOn: Binding(get: { model.draft.macOptions.startBeforeLogin }, set: {
                    model.draft.macOptions.startBeforeLogin = $0
                    if $0 {
                        model.draft.macOptions.autoConnectAtLogin = false
                    }
                })).wgexControl(.editor, "boot", label: EditorStrings.boot)
                Text(EditorStrings.bootWarning).font(.caption)
                Text(EditorStrings.fileVault).font(.caption)
                Toggle(EditorStrings.login, isOn: Binding(get: { model.draft.macOptions.autoConnectAtLogin }, set: {
                    model.draft.macOptions.autoConnectAtLogin = $0
                    if $0 {
                        model.draft.macOptions.startBeforeLogin = false
                    }
                })).wgexControl(.editor, "login", label: EditorStrings.login)
            }
        }
    }
#endif
