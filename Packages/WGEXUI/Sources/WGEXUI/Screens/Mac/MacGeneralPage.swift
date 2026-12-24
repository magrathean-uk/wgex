// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import SwiftUI
    import WGEXCore

    /// General (SPEC 8.1): selected tunnel, Dock and updates. Start-up stays per tunnel on the tunnel page (E1).
    package struct MacGeneralPage: View {
        @Bindable private var model: MacShellModel

        package init(model: MacShellModel) {
            self.model = model
        }

        package var body: some View {
            Form {
                Section {
                    MacControlRow {
                        Picker(selection: model.selectionBinding) {
                            // With tunnels there is always a selection, so there is no empty choice to leave the pane blank.
                            if model.profiles.isEmpty {
                                Text(MacStrings.chooseATunnel).lineLimit(1).tag(UUID?.none)
                            }
                            ForEach(model.profiles) { profile in Text(profile.name).lineLimit(1).tag(Optional(profile.id)) }
                        } label: {
                            Text(MacStrings.selectedTunnel).lineLimit(1)
                        }
                        .labelsHidden()
                        .wgexControl(.protection, "defaultTunnel", label: MacStrings.selectedTunnel)
                        .disabled(!model.canSelectProfile)
                    } label: {
                        Text(MacStrings.selectedTunnel).lineLimit(1)
                        Text(MacStrings.selectedTunnelNote)
                    }
                    MacControlRow {
                        Toggle(isOn: MacAppPagesPresentation.showsDockIcon(model)) {
                            Text(MacStrings.showWGEXInTheDock).lineLimit(1)
                        }
                        .toggleStyle(.switch).labelsHidden()
                        .wgexControl(.settings, "hideDockIcon", label: MacStrings.showWGEXInTheDock)
                    } label: {
                        Text(MacStrings.showWGEXInTheDock).lineLimit(1)
                    }
                    MacControlRow {
                        Toggle(isOn: model.openAtLoginBinding) {
                            Text(MacStrings.openWGEXAtLogin).lineLimit(1)
                        }
                        .toggleStyle(.switch).labelsHidden()
                        .disabled(model.busy || model.hostGuarded || model.loginTunnelKeepsApp)
                        .wgexControl(.settings, "openAtLogin", label: MacStrings.openWGEXAtLogin)
                    } label: {
                        Text(MacStrings.openWGEXAtLogin).lineLimit(1)
                        Text(model.loginTunnelKeepsApp ? MacStrings.openAtLoginKeptByTunnel : MacStrings.openAtLoginNote)
                    }
                    MacOpenAtLoginOffer(model: model, visible: model.savedRuleNeedsAppAtLogin, screen: .settings)
                    if let checks = MacAppPagesPresentation.automaticUpdateChecks(model) {
                        MacControlRow {
                            Toggle(isOn: checks) {
                                Text(MacStrings.checkForUpdatesAutomatically).lineLimit(1)
                            }
                            .toggleStyle(.switch).labelsHidden()
                            .wgexControl(.settings, "automaticUpdates", label: MacStrings.checkForUpdatesAutomatically)
                        } label: {
                            Text(MacStrings.checkForUpdatesAutomatically).lineLimit(1)
                            Text(MacStrings.automaticUpdatesNote)
                        }
                    }
                    // Only a build with an update feed has the command (never Debug or Lab).
                    if let update = model.updateCommand {
                        HStack {
                            Button(update.title) { model.runUpdateCommand?() }
                                .buttonStyle(.macSecondary)
                                .disabled(!update.enabled)
                                .wgexControl(.settings, "checkForUpdates", label: update.title)
                                .lineLimit(1).fixedSize()
                            Spacer(minLength: 0)
                        }
                    }
                } footer: {
                    Text(MacStrings.quittingDoesNotDisconnectTheTunnel).font(MacDesign.caption).foregroundStyle(MacDesign.label2)
                }
                MacCommandLineToolRows()
            }
            .formStyle(.macCards(title: MacSettingsTab.general.title))
        }
    }
#endif
