// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(iOS)
    import SwiftUI
    import UIKit
    import WGEXCore

    /// One tunnel (SPEC 5.2 carried to iOS by SPEC 10): the status word with the on/off switch at the top, as in the
    /// WireGuard app, then the Mac page's groups. Counters are sampled only while this page is visible and the app is
    /// active. Edit is in the navigation bar; Delete Tunnel… is at the foot.
    public struct IOSTunnelPage<Model: IOSAppState>: View {
        private let model: Model
        private let profileID: UUID
        /// Reports whether the protection page pushed from here has unsaved edits, so the window can ask before leaving it.
        private let onDirtyChange: ((Bool) -> Void)?
        @State private var editing = false
        @State private var deletion: IOSDeletionRequest?
        @State private var switching: IOSTunnelSwitching?
        @State private var noReply = false
        @State private var confirmingPause = false
        @Environment(\.scenePhase) private var scenePhase
        @Environment(\.dismiss) private var dismiss
        @Environment(\.dynamicTypeSize) private var typeSize

        public init(model: Model, profileID: UUID, onDirtyChange: ((Bool) -> Void)? = nil) {
            self.model = model
            self.profileID = profileID
            self.onDirtyChange = onDirtyChange
        }

        public var body: some View {
            Group {
                if let profile = model.profiles.first(where: { $0.id == profileID }) {
                    // Built from model changes only. Ages and countdowns tick inside their own small views.
                    content(profile)
                        .navigationTitle(profile.name)
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            ToolbarItem(placement: .primaryAction) {
                                Button(PlatformStrings.edit) { edit(profile) }
                                    .disabled(model.isBusy)
                                    .accessibilityIdentifier("wgex.tunnel.edit")
                            }
                        }
                        // The same named decision as the list's swipe and editing routes.
                        .iosDeleteDecision(model: model, request: $deletion) {
                            if !model.profiles.contains(where: { $0.id == profileID }) {
                                dismiss()
                            }
                        }
                } else if model.profiles.isEmpty {
                    ContentUnavailableView(
                        MacStrings.noTunnelsTitle,
                        systemImage: "network",
                        description: Text(PlatformStrings.addAConfigurationMadeForThisDevice),
                    )
                } else {
                    ContentUnavailableView(
                        IOSSelectionStrings.chooseTitle,
                        systemImage: "network",
                        description: Text(IOSSelectionStrings.chooseDescription),
                    )
                }
            }
            // Visible and active only: hiding the page or leaving the app cancels the task, which stops sampling.
            // Only this tunnel's page samples, and only while it is the running one: another profile's page has no
            // counters to show, so it keeps no read of the running profile alive.
            .task(id: WatchKey(active: scenePhase == .active, running: model.activeProfileID == profileID)) {
                guard scenePhase == .active, model.activeProfileID == profileID else { return }
                await model.watchStatistics()
            }
            .iosReplyWatcher(model: model, profileID: profileID, noReply: $noReply)
            .iosSwitchDecision(model: model, switching: $switching)
            .iosEditorSheet(model: model, isPresented: $editing)
        }

        private struct WatchKey: Equatable {
            let active: Bool
            let running: Bool
        }

        private func content(_ profile: TunnelProfile) -> some View {
            // Counters are attributed by the sample's own tunnel, never by whichever tunnel is active now.
            let sample = model.statisticsProfileID == profileID ? model.statistics : nil
            let page = IOSTunnelPagePresentation(
                profile: profile,
                status: model.status,
                activeProfileID: model.activeProfileID,
                userInitiated: model.userInitiated,
                statistics: sample,
                // The tunnel's own saved policy, never the shared one, which follows whichever tunnel runs.
                protection: profile.protection,
                device: UIDevice.current.userInterfaceIdiom == .pad ? .iPad : .iPhone,
                now: Date(),
                report: model.reportState,
                restartPending: model.protectionRestartID == profileID,
                signInPause: model.signInPause,
            )
            return Form {
                statusSection(page.status, profile: profile)
                // Where the person turned the tunnel on, not only on the list, which this page covers on iPhone.
                IOSTunnelNotices(model: model, profile: profile, noReply: noReply)
                ForEach(page.groups) { group in
                    Section {
                        ForEach(group.rows) { row in rowView(row, profile: profile, page: page) }
                    } header: {
                        Text(group.title)
                    } footer: {
                        if let note = group.note {
                            Text(note)
                                .accessibilityIdentifier("wgex.tunnel.exclusionWarning")
                        }
                    }
                }
                IOSTunnelExportSection<Model>(model: model, profile: profile)
                Section {
                    Button(role: .destructive) { requestDelete(profile) } label: {
                        Text(MacStrings.deleteTunnel).frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.isBusy)
                    .accessibilityIdentifier("wgex.tunnel.delete")
                }
            }
            .formStyle(.iosCards)
        }

        private func statusSection(_ status: IOSTunnelPagePresentation.Status, profile: TunnelProfile) -> some View {
            Section {
                Toggle(isOn: Binding(
                    get: { model.isTunnelOn(profileID) },
                    set: { model.turn(profileID, on: $0, asking: $switching) },
                )) {
                    IOSClockText(follows: status.followsClock) { now in
                        let live = status.followsClock ? IOSTunnelPagePresentation.liveStatus(
                            profile: profile, status: model.status, activeProfileID: model.activeProfileID,
                            userInitiated: model.userInitiated, report: model.reportState, now: now,
                        ) : status
                        // The sheet's status colour: success while Active, the text colour in every other state.
                        Text(live.word).fontWeight(.semibold).monospacedDigit()
                            .foregroundStyle(live.state == .active ? IOSDesign.success : IOSDesign.text)
                        if let detail = live.detail {
                            Text(detail)
                        }
                    }
                }
                .disabled(model.isBusy || model.applyingProfileID == profileID || model.keyIsMissing(profileID))
                .accessibilityIdentifier("wgex.tunnel.switch")
                if model.keyIsMissing(profileID) {
                    Text(PlatformStrings.keyMissing).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                        .accessibilityIdentifier("wgex.tunnel.keyMissing")
                }
                signInPauseRows(profile)
                if model.applyingProfileID == profileID {
                    HStack(spacing: IOSDesign.Space.medium) {
                        ProgressView()
                        Text(PlatformStrings.applyingChanges)
                    }
                    .accessibilityIdentifier("wgex.tunnel.applying")
                }
                if let message = model.operationMessage(for: profileID) {
                    Text(message).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                }
            }
        }

        /// Pause for Sign-In: offered while the kill switch is in force on this running tunnel; while the window is open, the
        /// warning, the countdown and End Now. The Mac's sign-in window has this one place on iPhone and iPad.
        @ViewBuilder private func signInPauseRows(_ profile: TunnelProfile) -> some View {
            if let pause = model.signInPause, pause.profileID == profileID {
                VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                    Label(PlatformStrings.signInPauseOpen, systemImage: "pause.circle").font(IOSDesign.body.weight(.semibold))
                    Text(PlatformStrings.signInPauseWarning).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    IOSClockText(follows: true) { now in
                        Text(pause.countdown(at: now)).monospacedDigit().accessibilityIdentifier("wgex.tunnel.signInPause.countdown")
                    }
                }
                .accessibilityElement(children: .contain)
                Button(PlatformStrings.signInPauseEnd) { Task { await model.endSignInPause() } }
                    .disabled(model.isBusy)
                    .accessibilityIdentifier("wgex.tunnel.signInPause.end")
            } else if let refusal = IOSSignInPause.lockdownRefusal(
                for: profile, tunnelOn: model.isTunnelOn(profileID), pause: model.signInPause,
            ) {
                Text(refusal).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    .accessibilityIdentifier("wgex.tunnel.signInPauseLockdown")
            } else if IOSSignInPause.isOffered(for: profile, tunnelOn: model.isTunnelOn(profileID), pause: model.signInPause) {
                Button(PlatformStrings.signInPause) { confirmingPause = true }
                    .disabled(model.isBusy)
                    .accessibilityIdentifier("wgex.tunnel.signInPause")
                    .confirmationDialog(
                        PlatformStrings.signInPause, isPresented: $confirmingPause, titleVisibility: .visible,
                    ) {
                        Button(PlatformStrings.signInPause) { Task { await model.startSignInPause(profileID) } }
                            .accessibilityIdentifier("wgex.tunnel.signInPause.confirm")
                        Button(MacStrings.cancel, role: .cancel) {}
                    } message: {
                        Text(PlatformStrings.signInPauseWarning)
                    }
            }
        }

        @ViewBuilder private func rowView(_ row: TunnelPageRow, profile: TunnelProfile, page: IOSTunnelPagePresentation) -> some View {
            switch row.link {
            case .routes:
                NavigationLink { IOSListPage(title: MacStrings.routes, items: page.routes) } label: { IOSRowLinkLabel { labelled(
                    row,
                    page: page,
                ) } }
                .buttonStyle(.plain)
                .contextMenu { copyButton(row) }
            case .exclusions:
                NavigationLink { IOSExclusionList(lines: page.exclusionLines) } label: { IOSRowLinkLabel { labelled(
                    row,
                    page: page,
                ) } }
                .buttonStyle(.plain)
                .contextMenu { copyButton(row) }
            case .protectionPage:
                NavigationLink {
                    IOSProtectionPage(model: model, profileID: profileID, onDirtyChange: onDirtyChange).id(profileID)
                } label: { IOSRowLinkLabel { labelled(row, page: page) } }
                    .buttonStyle(.plain)
            case .onDemand:
                NavigationLink {
                    IOSOnDemandPage(profile: profile) { edit(profile) }
                } label: { IOSRowLinkLabel { labelled(row, page: page) } }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("wgex.tunnel.onDemand")
            case .startup, nil:
                labelled(row, page: page).contextMenu { copyButton(row) }
            }
        }

        private func labelled(_ row: TunnelPageRow, page: IOSTunnelPagePresentation) -> some View {
            VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                LabeledContent(row.label) {
                    // One line beside the label; at accessibility text sizes the value sits under the label and may wrap. What
                    // waits for a restart is a sentence and is never cut: it says what is not in force yet.
                    rowValue(row, page: page)
                        .font(row.monospaced ? IOSDesign.body.monospaced() : IOSDesign.body)
                        .monospacedDigit()
                        .lineLimit(row.link == .protectionPage ? nil : typeSize.isAccessibilitySize ? 3 : 1)
                        .truncationMode(.middle)
                }
                // An abbreviated value is read in full, one entry per line, without leaving the page.
                if row.isInspectable, row.isAbbreviated {
                    ForEach(Array(row.inspection.enumerated()), id: \.offset) { _, entry in
                        Text(entry)
                            .font(IOSDesign.footer.monospaced())
                            .foregroundStyle(IOSDesign.textSecondary)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .accessibilityValue(row.copyValue)
        }

        /// The handshake age is the one row value that follows the clock; it advances here without a page rebuild.
        @ViewBuilder private func rowValue(_ row: TunnelPageRow, page: IOSTunnelPagePresentation) -> some View {
            if row.id == "lastHandshake", let at = page.handshakeAt {
                IOSClockText(follows: true) { now in Text(UIFormat.ago(at, now: now)) }
            } else {
                Text(row.value)
            }
        }

        private func copyButton(_ row: TunnelPageRow) -> some View {
            Button(row.copyActionTitle, systemImage: "doc.on.doc") { UIPasteboard.general.string = row.copyValue }
        }

        private func edit(_ profile: TunnelProfile) {
            Task {
                await model.openEditor(profile)
                editing = model.editor != nil
            }
        }

        private func requestDelete(_ profile: TunnelProfile) {
            deletion = IOSDeletionRequest(profiles: [profile], runningIDs: model.isTunnelOn(profile.id) ? [profile.id] : [])
        }
    }

    /// Content that reads a clock only where it says so: a one-second timeline for a countdown or an age, and a plain
    /// view, with no timer, for everything else.
    internal struct IOSClockText<Content: View>: View {
        internal let follows: Bool
        @ViewBuilder internal let content: (Date) -> Content

        internal var body: some View {
            if follows {
                TimelineView(.periodic(from: .now, by: 1)) { content($0.date) }
            } else {
                content(Date())
            }
        }
    }

    /// Every route or every exclusion of the tunnel, opened from the Routes or Exclusions row. A List, so a tunnel with
    /// hundreds of entries builds only the rows on screen.
    private struct IOSListPage: View {
        let title: String
        let items: [String]

        var body: some View {
            List {
                Section {
                    ForEach(Array(items.enumerated()), id: \.element) { index, item in
                        Text(item).monospacedDigit().textSelection(.enabled)
                            .foregroundStyle(IOSDesign.text)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .iosCardRow(IOSCardRowPosition(index: index, count: items.count))
                    }
                } header: {
                    IOSGroupHeading(title).iosListHeader()
                }
            }
            .iosCardList()
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    /// Every exclusion with its state, opened from the Exclusions row.
    private struct IOSExclusionList: View {
        let lines: [ExclusionLine]

        var body: some View {
            List {
                Section {
                    ForEach(Array(lines.enumerated()), id: \.element.id) { index, line in
                        VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                            Text(line.entry).monospacedDigit().foregroundStyle(IOSDesign.text)
                            Text(line.stateText).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                        }
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("wgex.tunnel.exclusion.\(line.entry)")
                        .iosCardRow(IOSCardRowPosition(index: index, count: lines.count))
                    }
                } header: {
                    IOSGroupHeading(MacStrings.exclusions).iosListHeader()
                }
            }
            .iosCardList()
            .navigationTitle(MacStrings.exclusions)
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    /// The tunnel's on-demand rule in words, opened from the Connect on demand row as the Mac opens its sheet; the
    /// rules themselves are set with Edit, in the editor's on-demand group (M06-T06).
    private struct IOSOnDemandPage: View {
        let profile: TunnelProfile
        let edit: () -> Void

        var body: some View {
            let form = IOSOnDemandForm(policy: profile.onDemand)
            Form {
                Section {
                    LabeledContent(IOSOnDemandStrings.detailRow, value: form.activationSummary)
                    if let ssids = form.ssidSummary {
                        LabeledContent(IOSOnDemandStrings.ssids, value: ssids).textSelection(.enabled)
                    }
                } footer: {
                    Text(PlatformStrings.onDemandNote)
                }
                Section {
                    Button(MacStrings.editEllipsis, action: edit)
                        .accessibilityIdentifier("wgex.tunnel.onDemandEdit")
                }
            }
            .formStyle(.iosCards)
            .navigationTitle(MacStrings.connectOnDemand)
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    /// The tunnel editor sheet, shared by Add Tunnel (create from scratch) and the tunnel page (edit).
    package struct IOSEditorSheet<Model: IOSAppState>: ViewModifier {
        package let model: Model
        @Binding package var isPresented: Bool

        package func body(content: Content) -> some View {
            content
                .onChange(of: model.editor == nil) {
                    _, empty in if empty {
                        isPresented = false
                    }
                }
                .sheet(isPresented: $isPresented, onDismiss: { model.closeEditor() }) {
                    if let editor = model.editor {
                        NavigationStack {
                            // "Add current network" needs the tunnel's VPN configuration, installed by its first save.
                            let installed = model.profiles.first { $0.id == editor.sourceProfile.id }
                            ProfileEditorForm(
                                model: editor,
                                // The draft is marked saved only when this returns; a throw keeps it dirty with its reason.
                                onSave: { profile, secrets in try await model.saveEditor(profile, secrets: secrets) },
                                onCancel: { isPresented = false },
                                connectedNetwork: installed != nil ? model.connectedNetwork : nil,
                                title: installed.map { MacStrings.editTunnelTitle($0.name) } ?? MacStrings.newTunnelTitle,
                            )
                            .disabled(model.isBusy)
                            .interactiveDismissDisabled(model.isBusy)
                            .safeAreaInset(edge: .bottom) {
                                if editor.saveStage.isWorking || model.applyingProfileID != nil {
                                    HStack(spacing: IOSDesign.Space.medium) {
                                        ProgressView()
                                        Text(editor.saveStage.message ?? PlatformStrings.applyingChanges)
                                    }
                                    .font(.footnote).padding().background(.background)
                                } else if let stage = editor.saveStage.message {
                                    Text(stage).font(.footnote).padding().background(.background)
                                } else if let message = model.operationMessage(for: editor.sourceProfile.id) {
                                    Text(message).font(.footnote).padding().background(.background)
                                }
                            }
                        }
                    }
                }
        }
    }

    package extension View {
        func iosEditorSheet(model: some IOSAppState, isPresented: Binding<Bool>) -> some View {
            modifier(IOSEditorSheet(model: model, isPresented: isPresented))
        }
    }
#endif
