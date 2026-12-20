// SPDX-License-Identifier: MIT

#if os(iOS)
    import SwiftUI
    import UIKit
    import WGEXCore

    private struct IOSArchiveShareSheet: UIViewControllerRepresentable {
        let url: URL

        func makeUIViewController(context _: Context) -> UIActivityViewController {
            UIActivityViewController(activityItems: [url], applicationActivities: nil)
        }

        func updateUIViewController(_: UIActivityViewController, context _: Context) {}
    }

    /// General (SPEC 8.1 where iOS has the setting): the zip export of every tunnel and the note that closing the app
    /// leaves the tunnel up. Default tunnel, start-up, Dock and notification settings do not exist on iOS.
    public struct IOSGeneralPage<Model: IOSAppState>: View {
        private let model: Model
        @State private var exporting = false
        @State private var sharing = false
        @State private var exportURL: URL?
        @State private var exportFailed = false

        public init(model: Model) {
            self.model = model
        }

        public var body: some View {
            Form {
                Section {
                    Button(PlatformStrings.exportZipArchive) {
                        exporting = true
                        exportFailed = false
                        Task {
                            defer { exporting = false }
                            do {
                                exportURL = try await model.exportArchive()
                                sharing = true
                            } catch { exportFailed = true }
                        }
                    }
                    .disabled(exportDisabled)
                    .opacity(exportDisabled ? 0.45 : 1)
                    .accessibilityIdentifier("wgex.general.exportArchive")
                    if exportFailed {
                        Text(PlatformStrings.archiveCouldNotBeExported).foregroundStyle(IOSDesign.textSecondary)
                    }
                } footer: {
                    Text(PlatformStrings.exportZipArchiveNote)
                }
                Section {} footer: {
                    Text(PlatformStrings.closingDoesNotDeactivateTheTunnel)
                }
            }
            .formStyle(.iosCards)
            .navigationTitle(MacStrings.general)
            .sheet(isPresented: $sharing, onDismiss: removeArchive) {
                if let exportURL {
                    IOSArchiveShareSheet(url: exportURL)
                }
            }
        }

        private var exportDisabled: Bool {
            model.profiles.isEmpty || model.isBusy || exporting
        }

        private func removeArchive() {
            if let exportURL {
                try? FileManager.default.removeItem(at: exportURL.deletingLastPathComponent())
            }
            exportURL = nil
        }
    }

    /// Protection (SPEC 8.2 where iOS has the setting): Force all traffic, Allow local network and DNS, each a control on
    /// this page only, then what WGEX cannot protect. iOS has no kill switch, Lockdown or sign-in window setting.
    /// The page belongs to one tunnel, named at the top and fixed for as long as it is open: its draft is that tunnel's own
    /// saved policy, so another tunnel running, or a change of the system's selection, never moves it. Save and Cancel
    /// appear with the first edit; nothing is written before Save.
    public struct IOSProtectionPage<Model: IOSAppState>: View {
        private let model: Model
        private let profileID: UUID?
        @State private var draft: IOSProtectionDraft?
        @State private var saving = false
        @State private var warning = false
        /// Reports whether the draft has unsaved edits, so the window can ask before leaving the page.
        private let onDirtyChange: ((Bool) -> Void)?
        @FocusState private var domainsFocused: Bool
        @Namespace private var transitions

        /// Opens on the selected tunnel (else the first), fixed from then on.
        public init(model: Model) {
            self.init(model: model, profileID: model.selectedProfileID ?? model.profiles.first?.id)
        }

        public init(model: Model, profileID: UUID?, onDirtyChange: ((Bool) -> Void)? = nil) {
            self.model = model
            self.profileID = profileID
            self.onDirtyChange = onDirtyChange
            _draft = State(initialValue: model.profiles.first { $0.id == profileID }.map(IOSProtectionDraft.init))
        }

        public var body: some View {
            Group {
                if let current = draft {
                    form(current)
                } else {
                    ContentUnavailableView(
                        MacStrings.noTunnelsTitle,
                        systemImage: "network",
                        description: Text(PlatformStrings.addAConfigurationMadeForThisDevice),
                    )
                }
            }
            .navigationTitle(MacStrings.protection)
            .navigationBarBackButtonHidden(draft?.isDirty == true)
            .toolbar {
                if draft?.isDirty == true {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(MacStrings.cancel) { draft?.revert() }
                            .disabled(saving)
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button(MacStrings.save) { save() }
                            .disabled(saving || model.isBusy)
                    }
                }
            }
            .onChange(of: draft?.isDirty == true) { _, dirty in onDirtyChange?(dirty) }
            .onDisappear { onDirtyChange?(false) }
            // An unedited page follows its tunnel's saved policy (for example after the editor saved it).
            .onChange(of: model.profiles.first { $0.id == profileID }?.protection) { _, _ in
                if draft?.isDirty != true, let profile = model.profiles.first(where: { $0.id == profileID }) {
                    draft = IOSProtectionDraft(profile: profile)
                }
            }
        }

        private func form(_ current: IOSProtectionDraft) -> some View {
            Form {
                Section {
                    LabeledContent(IOSSelectionStrings.protectionTunnel, value: current.profileName)
                } footer: {
                    VStack(alignment: .leading, spacing: IOSDesign.Space.medium) {
                        Text(applyNote(current))
                        if IOSProtectionDecisions.showsRestart(restartID: model.protectionRestartID, profileID: current.profileID) {
                            Button(IOSSelectionStrings.restartNow) {
                                Task { await model.restartTunnel(current.profileID) }
                            }
                            .disabled(!IOSProtectionDecisions.restartEnabled(isBusy: model.isBusy))
                        }
                    }
                }
                Section {
                    Toggle(
                        PlatformStrings.forceAllTraffic,
                        isOn: Binding(get: { draft?.policy.effectiveIOS.includeAllNetworks ?? false }, set: {
                            if $0 {
                                warning = true
                            } else {
                                draft?.includeAllNetworks = false
                            }
                        }),
                    )
                    .matchedTransitionSource(id: "force", in: transitions)
                    .disabled(draft?.policy.killSwitchInForce ?? false)
                    .accessibilityIdentifier("wgex.protection.forceAllTraffic")
                } footer: {
                    Text(PlatformStrings.forceAllTrafficNote)
                }
                Section {
                    // With Force all traffic in force (the setting, or the tunnel's kill switch or lockdown) the local network
                    // is blocked and the toggle shows it, disabled: it is not a choice then.
                    Toggle(
                        MacStrings.allowLocalNetwork,
                        isOn: Binding(get: { draft?.policy.effectiveIOS.excludeLocalNetworks ?? false }, set: {
                            draft?.excludeLocalNetworks = $0
                        }),
                    )
                    .disabled(draft?.policy.effectiveIOS.includeAllNetworks ?? false)
                    .accessibilityIdentifier("wgex.protection.allowLocalNetwork")
                } footer: {
                    Text(MacStrings.allowLocalNetworkNote)
                }
                Section {
                    dnsRow(current)
                    if case .split = current.dnsPolicy {
                        // The text is kept as typed, so a trailing comma or space survives until the person finishes.
                        TextField(EditorStrings.splitDomains, text: Binding(get: { draft?.splitText ?? "" }, set: {
                            draft?.splitText = $0
                        }))
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                        .focused($domainsFocused)
                        // The whole 44 pt row focuses the field, not only its line of text.
                        .frame(maxWidth: .infinity, minHeight: domainsRowHeight, alignment: .leading)
                        .iosRowTapArea { domainsFocused = true }
                    }
                } footer: {
                    if current.dnsPolicy == .systemDefault {
                        Text(UserStrings.systemDNSWarning)
                    }
                }
                if let message = model.operationMessage {
                    Section { Text(message).foregroundStyle(IOSDesign.textSecondary) }
                }
                Section(MacStrings.whatWGEXCannotProtect) {
                    Text(MacStrings.limitLocalNetwork).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    Text(PlatformStrings.limitRouteExclusions).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                }
            }
            .formStyle(.iosCards)
            .disabled(saving)
            .sheet(isPresented: $warning) {
                WarningSheet(content: .forceAllTraffic, onConfirm: {
                    draft?.includeAllNetworks = true; warning = false
                }, onCancel: { warning = false })
                    .modifier(ShellZoomTransition(id: "force", namespace: transitions))
            }
        }

        /// Saved preferences are not the active state: a running tunnel keeps what it started with.
        private func applyNote(_ current: IOSProtectionDraft) -> String {
            model.protectionRestartID == current.profileID
                ? IOSSelectionStrings.appliesAfterRestart(current.profileName)
                : model.isTunnelOn(current.profileID)
                ? IOSSelectionStrings.appliesNextStartRunning(current.profileName)
                : IOSSelectionStrings.appliesNextStart(current.profileName)
        }

        private func save() {
            guard let current = draft, !saving else { return }
            saving = true
            Task {
                defer { saving = false }
                if await model.saveProtection(current.committed, for: current.profileID),
                   let profile = model.profiles.first(where: { $0.id == current.profileID })
                {
                    draft = IOSProtectionDraft(profile: profile)
                }
            }
        }

        /// The DNS pop-up as a value row: the label on the left, the chosen policy on the right in textSecondary with an
        /// up-down glyph, and the whole row opens the menu of choices.
        private func dnsRow(_ current: IOSProtectionDraft) -> some View {
            let name = dnsPolicyName(current)
            return Menu {
                Picker(PlatformStrings.dnsPolicy, selection: Binding(
                    get: { draft?.dnsPolicy ?? .tunnelAll },
                    set: { draft?.dnsPolicy = $0 },
                )) {
                    Text(EditorStrings.tunnelDNS).tag(DNSPolicy.tunnelAll)
                    Text(EditorStrings.splitDNS).tag(splitPolicy(current))
                    Text(EditorStrings.systemDNS).tag(DNSPolicy.systemDefault)
                }
            } label: {
                LabeledContent(PlatformStrings.dnsPolicy) {
                    HStack(spacing: IOSDesign.Space.micro * 2) {
                        Text(name)
                        Image(systemName: "chevron.up.chevron.down")
                            .font(IOSDesign.footer.weight(.semibold))
                            .foregroundStyle(IOSDesign.label3)
                            .accessibilityHidden(true)
                    }
                }
            }
            .menuStyle(.button)
            .buttonStyle(.iosRowAction)
            .accessibilityLabel(Text(PlatformStrings.dnsPolicy))
            .accessibilityValue(Text(name))
        }

        /// The split-domains field's height inside its card row's padding, so the field fills the 44 pt row.
        private var domainsRowHeight: CGFloat {
            IOSDesignScale.minimumTouchHeight - 2 * IOSDesign.Space.rowVertical
        }

        private func dnsPolicyName(_ current: IOSProtectionDraft) -> String {
            switch current.dnsPolicy {
            case .tunnelAll: EditorStrings.tunnelDNS
            case .split: EditorStrings.splitDNS
            case .systemDefault: EditorStrings.systemDNS
            }
        }

        private func splitPolicy(_ current: IOSProtectionDraft) -> DNSPolicy {
            if case .split = current.dnsPolicy {
                current.dnsPolicy
            } else {
                .split([])
            }
        }
    }

    /// About (SPEC 8.5, DEC-110 items 19 and 20): name, version with build, MIT licence, thanks to WireGuard, the
    /// bundled WireGuard revision and the licences. No documentation row.
    public struct IOSAboutPage: View {
        private let engineVersion: String

        public init(engineVersion: String) {
            self.engineVersion = engineVersion
        }

        public var body: some View {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                        Text(MacStrings.appName).font(.title2.bold())
                        Text(AboutText.versionLine(Bundle.main.infoDictionary))
                            .foregroundStyle(IOSDesign.textSecondary).monospacedDigit().textSelection(.enabled)
                        Text(MacStrings.mitLicence).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("wgex.about.identity")
                    LabeledContent(PlatformStrings.wireGuardBackend, value: engineVersion).textSelection(.enabled)
                }
                Section(MacStrings.acknowledgements) {
                    Text(MacStrings.thanksToWireGuard)
                    LabeledContent("wireguard-apple", value: MacStrings.wireGuardLicence)
                    LabeledContent("wombat-vpn", value: MacStrings.wombatLicence)
                    LabeledContent(MacStrings.firezoneSwiftComponents, value: MacStrings.firezoneLicence)
                    Text(MacStrings.thirdPartyLicenceNoticesAre).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                }
                Section {} footer: {
                    Text(MacStrings.wireGuardTrademarkDisclaimer)
                }
            }
            .formStyle(.iosCards)
            .navigationTitle(MacStrings.about)
        }
    }
#endif
