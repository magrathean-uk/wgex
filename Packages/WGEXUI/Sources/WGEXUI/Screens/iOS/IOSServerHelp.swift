// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(iOS)
    import SwiftUI
    import UIKit
    import WGEXCore

    /// Opens the page that says what to check when the server does not answer.
    internal struct IOSServerHelpButton<Model: IOSAppState>: View {
        internal let model: Model
        internal let profileID: UUID
        /// False where the page only explains, such as on the result of Add and Activate.
        internal var offersRetry = true
        @State private var showing = false

        internal var body: some View {
            Button(PlatformStrings.serverHelpAction) { showing = true }
                .accessibilityIdentifier("wgex.serverHelp.open")
                .sheet(isPresented: $showing) {
                    IOSServerHelpPage(model: model, profileID: profileID, offersRetry: offersRetry)
                }
        }
    }

    /// The server address and this device's public key, what to check, and Edit and Try Again. It reads only what is saved on
    /// the device and sends nothing.
    private struct IOSServerHelpPage<Model: IOSAppState>: View {
        let model: Model
        let profileID: UUID
        let offersRetry: Bool
        @State private var editing = false
        @State private var switching: IOSTunnelSwitching?
        @Environment(\.dismiss) private var dismiss

        private var profile: TunnelProfile? { model.profiles.first { $0.id == profileID } }

        var body: some View {
            NavigationStack {
                Form {
                    if let profile {
                        facts(profile)
                    }
                    Section(PlatformStrings.serverHelpChecks) {
                        ForEach(PlatformStrings.serverHelpList, id: \.self) { Text($0) }
                    }
                    if offersRetry, let profile {
                        Section {
                            Button(PlatformStrings.edit) { edit(profile) }
                                .accessibilityIdentifier("wgex.serverHelp.edit")
                            Button(PlatformStrings.scanTryAgain, action: tryAgain)
                                .accessibilityIdentifier("wgex.serverHelp.tryAgain")
                        }
                        .disabled(model.isBusy)
                    }
                }
                .formStyle(.iosCards)
                .navigationTitle(PlatformStrings.serverHelpTitle)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) { Button(MacStrings.done) { dismiss() } }
                }
            }
            .iosEditorSheet(model: model, isPresented: $editing)
            .iosSwitchDecision(model: model, switching: $switching) { dismiss() }
        }

        private func facts(_ profile: TunnelProfile) -> some View {
            let addresses = profile.peers.compactMap { $0.endpoint?.stringRepresentation }
            let key = profile.interface.publicKey.base64
            let keyLabel = UIDevice.current.userInterfaceIdiom == .pad
                ? PlatformStrings.thisIPadsPublicKey : PlatformStrings.thisIPhonesPublicKey
            return Section {
                LabeledContent(
                    PlatformStrings.serverHelpAddress,
                    value: addresses.isEmpty ? PlatformStrings.serverHelpNoAddress : addresses.joined(separator: ", "),
                )
                VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                    Text(keyLabel)
                    Text(key).font(IOSDesign.footer.monospaced()).foregroundStyle(IOSDesign.textSecondary)
                        .textSelection(.enabled)
                }
                .accessibilityElement(children: .combine)
                Button(PlatformStrings.serverHelpCopyKey, systemImage: "doc.on.doc") { UIPasteboard.general.string = key }
                    .accessibilityIdentifier("wgex.serverHelp.copyKey")
            }
        }

        private func edit(_ profile: TunnelProfile) {
            Task {
                await model.openEditor(profile)
                editing = model.editor != nil
            }
        }

        /// A tunnel that is still on is restarted; one that was disconnected is turned on, after asking when another one is on.
        private func tryAgain() {
            if !model.isTunnelOn(profileID), let request = model.switchQuestion(for: profileID) {
                switching = IOSTunnelSwitching(id: profileID, request: request)
                return
            }
            dismiss()
            Task {
                if model.isTunnelOn(profileID) {
                    await model.restartTunnel(profileID)
                } else {
                    await model.setTunnel(profileID, on: true)
                }
            }
        }
    }
#endif
