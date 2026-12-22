// SPDX-License-Identifier: MIT

#if os(iOS)
    import CoreTransferable
    import SwiftUI
    import UIKit
    import UniformTypeIdentifiers
    import WGEXCore

    /// General (SPEC 8.1 where iOS has the setting): the zip export of every tunnel and the note that closing the app
    /// leaves the tunnel up. Default tunnel, start-up, Dock and notification settings do not exist on iOS.
    public struct IOSGeneralPage<Model: IOSAppState>: View {
        private let model: Model

        public init(model: Model) {
            self.model = model
        }

        public var body: some View {
            Form {
                IOSArchiveExportSection(model: model)
                Section {} footer: {
                    Text(PlatformStrings.closingDoesNotDeactivateTheTunnel)
                }
            }
            .formStyle(.iosCards)
            .navigationTitle(MacStrings.general)
        }
    }

    /// Protection (SPEC 8.2 where iOS has the setting): Kill switch, Allow local network and DNS, each a control on
    /// this page only, then what WGEX cannot protect. iOS has no sign-in window setting; Pause for Sign-In is on the tunnel page.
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
                            .disabled(saving || model.isBusy || draft?.isValid == false)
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
                summarySection(current)
                killSwitchSection
                localNetworkSection
                dnsSection(current)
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
                WarningSheet(content: .killSwitch, onConfirm: {
                    draft?.chooseKillSwitch(true); warning = false
                }, onCancel: { warning = false })
                    .modifier(ShellZoomTransition(id: "force", namespace: transitions))
            }
        }

        /// The tunnel name and what happens to a change.
        private func summarySection(_ current: IOSProtectionDraft) -> some View {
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
        }

        /// The Kill switch, behind its confirmation. It can be turned off here as well as on; only always-on lockdown holds it,
        /// and the caption says so.
        private var killSwitchSection: some View {
            Section {
                // The saved setting stays as it is during a Pause for Sign-In; the page says what is in force.
                if let pause = model.signInPause, pause.profileID == profileID {
                    VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                        Label(PlatformStrings.killSwitchPaused, systemImage: "pause.circle").font(IOSDesign.body.weight(.semibold))
                        IOSClockText(follows: true) { now in
                            Text(pause.countdown(at: now)).monospacedDigit()
                                .accessibilityIdentifier("wgex.protection.signInPause.countdown")
                        }
                        Text(PlatformStrings.signInPauseOpen).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    }
                    .accessibilityElement(children: .contain)
                    .accessibilityIdentifier("wgex.protection.signInPause")
                }
                Toggle(
                    PlatformStrings.killSwitch,
                    isOn: Binding(get: { draft?.killSwitchIsOn ?? false }, set: {
                        if $0 {
                            warning = true
                        } else {
                            draft?.chooseKillSwitch(false)
                        }
                    }),
                )
                .matchedTransitionSource(id: "force", in: transitions)
                .disabled(pausePresentation.switchDisabled || !(draft?.killSwitchIsEditable ?? true))
                .accessibilityIdentifier("wgex.protection.killSwitch")
            } footer: {
                VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                    // The switch holds the saved value; during the window it says so, and the note below would be false.
                    if let pause = pausePresentation.pause {
                        IOSClockText(follows: true) { now in
                            Text(pausePresentation.caption(savedOn: draft?.killSwitchIsOn ?? false, at: now) ?? pause.countdown(at: now))
                                .accessibilityIdentifier("wgex.protection.killSwitchSaved")
                        }
                    }
                    if let profile = model.profiles.first(where: { $0.id == profileID }),
                       let refusal = IOSSignInPause.lockdownRefusal(
                           for: profile, tunnelOn: model.isTunnelOn(profile.id), pause: model.signInPause,
                       ) {
                        Text(refusal).accessibilityIdentifier("wgex.protection.signInPauseLockdown")
                    }
                    // The running session has not taken the saved setting: the switch is not shown as simply on or off.
                    if model.signInPause?.profileID != profileID, let saved = pendingKillSwitch {
                        Text(saved ? PlatformStrings.killSwitchOnAfterRestart : PlatformStrings.killSwitchOffAfterRestart)
                            .font(IOSDesign.footer.weight(.semibold))
                            .accessibilityIdentifier("wgex.protection.killSwitchPending")
                    }
                    if pausePresentation.showsKillSwitchNote {
                        Text(PlatformStrings.killSwitchNote)
                    }
                    if draft?.killSwitchIsEditable == false {
                        Text(PlatformStrings.killSwitchHeldByLockdown)
                    } else if let warning = ProtectionWarnings.killSwitchTurnedOn(platform: .iOS) {
                        Text(warning)
                    }
                }
            }
        }

        private var pausePresentation: IOSKillSwitchPausePresentation {
            IOSKillSwitchPausePresentation(pause: model.signInPause, profileID: profileID)
        }

        /// The saved policy while it waits for the running tunnel to restart; nil when nothing waits.
        private var pendingSaved: ProtectionPolicy? {
            guard let profileID, IOSProtectionDecisions.showsRestart(restartID: model.protectionRestartID, profileID: profileID),
                  let saved = model.profiles.first(where: { $0.id == profileID }) else { return nil }
            return saved.protection
        }

        /// The saved Kill switch value while it waits for the running tunnel to restart; nil when nothing waits.
        private var pendingKillSwitch: Bool? {
            pendingSaved?.effectiveIOS.includeAllNetworks
        }

        /// Allow Local Network follows what the Kill switch leaves open.
        private var localNetworkSection: some View {
            Section {
                // With the kill switch in force (the setting, or the tunnel's lockdown) the local network is blocked and the
                // toggle shows it, disabled, with the reason in its caption: it is not a choice then.
                Toggle(
                    MacStrings.allowLocalNetwork,
                    isOn: Binding(get: { draft?.policy.effectiveIOS.excludeLocalNetworks ?? false }, set: {
                        draft?.excludeLocalNetworks = $0
                    }),
                )
                .disabled(draft?.policy.effectiveIOS.includeAllNetworks ?? false)
                .accessibilityIdentifier("wgex.protection.allowLocalNetwork")
            } footer: {
                VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                    // The running session still has the earlier choice: the toggle is not shown as simply on or off.
                    if let saved = pendingSaved?.effectiveIOS.excludeLocalNetworks {
                        Text(saved ? PlatformStrings.localNetworkAllowedAfterRestart : PlatformStrings.localNetworkNotAllowedAfterRestart)
                            .font(IOSDesign.footer.weight(.semibold))
                            .accessibilityIdentifier("wgex.protection.localNetworkPending")
                    }
                    Text(MacStrings.allowLocalNetworkNote)
                    if draft?.policy.effectiveIOS.includeAllNetworks == true {
                        Text(PlatformStrings.localNetworkHeldByKillSwitch)
                    }
                }
            }
        }

        /// The DNS choice and, for split DNS, the domains.
        private func dnsSection(_ current: IOSProtectionDraft) -> some View {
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
            .buttonStyle(.borderless)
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
        private let exportLog: (@MainActor @Sendable () -> Data)?
        private let acknowledgements: String?

        /// `exportLog` is the shared log's export; with it the Help group also offers the diagnostics file.
        /// `acknowledgements` is the bundled notices text; nil when the build could not load it.
        public init(
            engineVersion: String, acknowledgements: String? = nil, exportLog: (@MainActor @Sendable () -> Data)? = nil,
        ) {
            self.engineVersion = engineVersion
            self.acknowledgements = acknowledgements
            self.exportLog = exportLog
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
                    NavigationLink {
                        IOSAcknowledgementsPage(text: acknowledgements ?? MacStrings.acknowledgementsUnavailable)
                    } label: {
                        LabeledContent(MacStrings.acknowledgements, value: acknowledgements == nil ? MacStrings.unavailable : "")
                    }
                    .accessibilityIdentifier("wgex.about.acknowledgements")
                }
                helpSection
                Section {} footer: {
                    Text(MacStrings.wireGuardTrademarkDisclaimer)
                }
            }
            .formStyle(.iosCards)
            .navigationTitle(MacStrings.about)
            .navigationBarTitleDisplayMode(.inline)
        }

        /// Report a problem opens the issues page; Export diagnostics shares a file made on this device. Neither sends
        /// anything by itself.
        private var helpSection: some View {
            Section {
                Link(HelpCopy.reportTitle, destination: HelpCopy.reportURL)
                    .accessibilityIdentifier("wgex.about.reportProblem")
                Link(HelpCopy.privacyTitle, destination: HelpCopy.privacyURL)
                    .accessibilityIdentifier("wgex.about.privacyPolicy")
                if let exportLog {
                    let version = AboutText.versionLine(Bundle.main.infoDictionary)
                    ShareLink(
                        item: IOSDiagnosticsExport(
                            fileName: HelpCopy.diagnosticsFilename(at: Date()),
                            read: { DiagnosticsReport.data(log: exportLog(), appVersion: version, engineVersion: engineVersion) },
                        ),
                        preview: SharePreview(HelpCopy.previewTitle),
                    ) {
                        Text(HelpCopy.exportTitle)
                    }
                    .accessibilityIdentifier("wgex.about.exportDiagnostics")
                }
            } header: {
                Text(HelpCopy.sectionTitle)
            } footer: {
                VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                    Text(HelpCopy.reportNote)
                    if exportLog != nil { Text(HelpCopy.exportNote) }
                }
            }
        }
    }

    /// The diagnostics as a named plain-text file, so the share sheet can save it to Files for attaching.
    private nonisolated struct IOSDiagnosticsExport: Transferable {
        let fileName: String
        let read: @MainActor @Sendable () -> Data

        static var transferRepresentation: some TransferRepresentation {
            DataRepresentation(exportedContentType: .plainText) { await $0.read() }
                .suggestedFileName { $0.fileName }
        }
    }
#endif
