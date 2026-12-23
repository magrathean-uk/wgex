// SPDX-License-Identifier: MIT

#if os(iOS)
    import SwiftUI
    import UIKit
    import WGEXCore

    /// A page of the first screen's list.
    public enum IOSPage: Hashable, Sendable {
        case tunnel(UUID), general, protection, log, about
    }

    /// The app's one window (SPEC 10): the Mac sidebar's content as a grouped list (tunnels with their state, then
    /// General, Protection, Log and About, then Add Tunnel… in its own group). iPad shows the list beside the page;
    /// iPhone pushes the page. `debug` adds a test-build page to General's navigation bar.
    public struct IOSShellScreen<Model: IOSAppState, Debug: View>: View {
        private struct AddRequest: Identifiable {
            let id = UUID()
            let source: IOSImportSource
        }

        private let model: Model
        private let debug: () -> Debug
        @State private var selection: IOSPage?
        @State private var column: NavigationSplitViewColumn = .sidebar
        @State private var adding: AddRequest?
        @State private var editing = false
        @State private var chosenFirst = false
        /// The last tunnel the window showed: Settings > Protection names it on entry and edits it, not whichever tunnel runs.
        @State private var lastTunnel: UUID?
        /// The tunnel Settings > Protection was opened for; fixed until the page is opened again.
        @State private var protectionTarget: UUID?
        @State private var protectionDirty = false
        @State private var pendingSelection: IOSPage??
        @Environment(\.horizontalSizeClass) private var sizeClass

        public init(model: Model, @ViewBuilder debug: @escaping () -> Debug) {
            self.model = model
            self.debug = debug
        }

        public var body: some View {
            Group {
                window
            }
            .tint(IOSDesign.accent)
            .iosMigrationCleanupSuggestion(model: model)
            .iosMigrationKillSwitchApplier(model: model, isEnabled: !showsSetup)
            .iosFirstConnectTest(model: model, isEnabled: !showsSetup)
            .iosFirstTunnelOffer(model: model, sheetOpen: adding != nil || editing)
            .iosTakeoverWatcher(model: model)
            .iosRefusedFileAlert(
                model: model, isBlocked: adding != nil || editing || model.restorationPending || !model.onboardingComplete,
            )
            // Setup closes only by its own buttons, which set `onboardingComplete`.
            .fullScreenCover(isPresented: Binding(get: { showsSetup }, set: { _ in })) {
                IOSOnboardingScreen(model: model)
            }
            .sheet(item: $adding, onDismiss: dismissedAdd) { request in
                IOSAddTunnelSheet(model: model, initialSource: request.source, createEmpty: createEmpty) { adding = nil }
            }
            .iosEditorSheet(model: model, isPresented: $editing)
            // Open In and the share sheet queue a review, perhaps during onboarding or an edit. It is offered once the
            // current task ends, so every change that can end one asks again; explicit cancellation clears the queue.
            .onChange(of: model.review == nil, initial: true) { _, _ in offerPendingReview() }
            .onChange(of: model.onboardingComplete) { _, _ in offerPendingReview() }
            .onChange(of: model.restorationPending) { _, _ in offerPendingReview() }
            .onChange(of: editing) { _, _ in offerPendingReview() }
            .onChange(of: model.isBusy) { _, _ in offerPendingReview() }
            .alert(
                "Discard Protection Changes?",
                isPresented: Binding(get: { pendingSelection != nil }, set: { if !$0 { pendingSelection = nil } }),
            ) {
                Button(MacStrings.discardChangesAction, role: .destructive) {
                    if let next = pendingSelection {
                        protectionDirty = false
                        selection = next
                    }
                    pendingSelection = nil
                }
                Button(MacStrings.keepEditingAction, role: .cancel) { pendingSelection = nil }
            } message: {
                Text("The unsaved protection changes will be lost.")
            }
            .onChange(of: selection) { _, page in
                if case let .tunnel(id) = page {
                    lastTunnel = id
                }
                if page == .protection {
                    protectionTarget = currentProtectionTarget
                }
            }
            .onChange(of: model.profiles.map(\.id), initial: true) { old, ids in
                recoverSelection(old: old, new: ids)
                chooseFirstPage(ids)
            }
            .onChange(of: model.activeProfileID) { _, _ in chooseFirstPage(model.profiles.map(\.id)) }
        }

        /// Setup covers the window only once the stored state has been read and says that setup is not finished, so a person who
        /// finished it never sees it come and go at a launch.
        private var showsSetup: Bool {
            !model.onboardingComplete && !model.restorationPending && !model.storeLocked && !model.storageUnavailable
        }

        /// The window: the tunnels, or why they cannot be shown yet.
        @ViewBuilder private var window: some View {
            if model.storageUnavailable {
                IOSStorageUnavailableView()
            } else if model.storeLocked {
                IOSLockedView()
            } else if model.restorationPending {
                IOSRestoringView()
            } else {
                NavigationSplitView(preferredCompactColumn: $column) {
                    IOSHomeList(model: model, selection: guardedSelection, marksSelection: sizeClass == .regular) { add(.review) }
                        .navigationSplitViewColumnWidth(min: 260, ideal: 300, max: 360)
                } detail: {
                    NavigationStack { page(selection) }
                }
            }
        }

        /// The last tunnel shown, else the selection, else the first; read once when Protection opens.
        private var currentProtectionTarget: UUID? {
            [lastTunnel, model.selectedProfileID].compactMap(\.self).first { id in model.profiles.contains { $0.id == id } }
                ?? model.profiles.first?.id
        }

        /// A tap in the list never discards a dirty protection draft without asking.
        private var guardedSelection: Binding<IOSPage?> {
            Binding(get: { selection }, set: { next in
                if IOSProtectionDecisions.navigation(
                    dirty: protectionDirty,
                    onProtection: selection == .protection,
                    leavesProtection: next != .protection,
                ) == .askToDiscard {
                    pendingSelection = .some(next)
                } else {
                    selection = next
                }
            })
        }

        @ViewBuilder private func page(_ page: IOSPage?) -> some View {
            switch page {
            case let .tunnel(id): IOSTunnelPage(model: model, profileID: id).id(id)
            case .general:
                IOSGeneralPage(model: model).toolbar {
                    if Debug.self != EmptyView.self {
                        ToolbarItem { NavigationLink("Debug", destination: debug) }
                    }
                }
            case .protection:
                let target = protectionTarget ?? currentProtectionTarget
                IOSProtectionPage(model: model, profileID: target) { protectionDirty = $0 }.id(target)
            case .log: IOSLogScreen(model: model)
            case .about:
                IOSAboutPage(
                    engineVersion: model.engineVersion, acknowledgements: model.acknowledgements,
                    exportLog: { [model] in model.exportLog() },
                )
            case nil where model.profiles.isEmpty:
                // The genuine empty state: only an empty list shows it.
                ContentUnavailableView {
                    Label(MacStrings.noTunnelsTitle, systemImage: "network")
                } description: {
                    Text(PlatformStrings.addAConfigurationMadeForThisDevice)
                } actions: {
                    Button(MacStrings.addTunnel) { add(.review) }
                }
            case nil:
                ContentUnavailableView(
                    IOSSelectionStrings.chooseTitle,
                    systemImage: "network",
                    description: Text(IOSSelectionStrings.chooseDescription),
                )
            }
        }

        /// On iPad the window opens on the active tunnel, else the first (SPEC 5.1); iPhone opens on the list.
        private func chooseFirstPage(_ ids: [UUID]) {
            guard sizeClass == .regular, !chosenFirst, selection == nil, let first = model.activeProfileID ?? ids.first else { return }
            chosenFirst = true
            selection = .tunnel(first)
        }

        /// A removed selection moves to the row that took its place on iPad, or invites a choice; compact width returns to
        /// the list. Only an empty list ends up with the empty state.
        private func recoverSelection(old: [UUID], new ids: [UUID]) {
            guard case let .tunnel(removed) = selection, !ids.contains(removed) else { return }
            if sizeClass == .regular, let next = IOSSelectionRecovery.replacement(removed: removed, oldIDs: old, newIDs: ids) {
                selection = .tunnel(next)
            } else {
                selection = nil
                column = .sidebar
            }
        }

        private func offerPendingReview() {
            guard mayOffer(hasReview: true) else { return }
            // Nothing is open: a file that arrived while an import was being saved has its turn.
            if model.review == nil { model.openHeldImport() }
            if mayOffer(hasReview: model.review != nil) { add(.review) }
        }

        private func mayOffer(hasReview: Bool) -> Bool {
            IOSPendingReviewPlan.shouldOffer(
                hasReview: hasReview, onboardingComplete: model.onboardingComplete,
                restorationPending: model.restorationPending, addSheetOpen: adding != nil, editorOpen: editing,
            )
        }

        private func add(_ source: IOSImportSource) {
            adding = AddRequest(source: source)
        }

        private func dismissedAdd() {
            // Leaving the sheet by a swipe drops any review it was showing; Create Empty Tunnel opens the editor next.
            if model.editor == nil {
                model.cancelImport()
                offerPendingReview()
            } else {
                editing = true
            }
        }

        private func createEmpty() {
            model.cancelImport()
            model.createFromScratch()
            adding = nil
        }
    }

    public extension IOSShellScreen where Debug == EmptyView {
        init(model: Model) {
            self.init(model: model) { EmptyView() }
        }
    }

    /// The first screen's grouped list. Tunnels show a short state word after the name only when not inactive.
    private struct IOSHomeList<Model: IOSAppState>: View {
        let model: Model
        @Binding var selection: IOSPage?
        /// True where the list stays beside the page (iPad). Read from the window: the sidebar column itself is compact.
        let marksSelection: Bool
        let add: () -> Void
        @State private var deletion: IOSDeletionRequest?
        @State private var unreadableDeletion: IOSUnreadableTunnel?
        @Environment(\.dynamicTypeSize) private var typeSize

        private let settingsPages: [(page: IOSPage, title: String)] = [
            (.general, MacStrings.general), (.protection, MacStrings.protection),
            (.log, MacStrings.rawLog), (.about, MacStrings.about),
        ]

        /// A run left for later can be picked up again in this session; the first-run screen resumes at its saved step.
        private var offersFinish: Bool { IOSMigrationHome.offersFinish(model.migration) }

        private func finishSettingUp() {
            model.onboardingComplete = false
        }

        var body: some View {
            List(selection: $selection) {
                IOSTakeoverSection(model: model)
                IOSFirstConnectListSection(model: model)
                migrationNoticeSection
                noticeSection
                tunnelsSection
                unreadableSection
                settingsSection
                addSection
            }
            .iosCardList()
            .navigationTitle(MacStrings.appName)
            .toolbar {
                ToolbarItem { EditButton() }
                // A long list keeps Add in reach without scrolling to its end; the row below stays for every list.
                if IOSFormLayout.offersToolbarAdd(tunnelCount: model.profiles.count) {
                    ToolbarItem(placement: .topBarLeading) {
                        Button(MacStrings.addTunnel, systemImage: "plus", action: add)
                            .accessibilityIdentifier("wgex.addProfile.toolbar")
                    }
                }
            }
            // Swipe and list editing present the same named decision as the detail page's Delete Tunnel.
            .iosDeleteDecision(model: model, request: $deletion)
            .alert(
                unreadableDeletion.map { MacStrings.deleteTunnelTitle($0.title) } ?? "",
                isPresented: Binding(get: { unreadableDeletion != nil }, set: { if !$0 { unreadableDeletion = nil } }),
                presenting: unreadableDeletion,
            ) { tunnel in
                Button(MacStrings.deleteAction, role: .destructive) { Task { await model.deleteUnreadable(tunnel.id) } }
                Button(MacStrings.cancel, role: .cancel) {}
            } message: { _ in
                Text(PlatformStrings.unreadableTunnelDelete)
            }
        }

        private func requestDelete(at offsets: IndexSet) {
            let named = offsets.compactMap { model.profiles.indices.contains($0) ? model.profiles[$0] : nil }
            guard !named.isEmpty else { return }
            deletion = IOSDeletionRequest(profiles: named, runningIDs: Set(named.map(\.id).filter { model.isTunnelOn($0) }))
        }

        /// The sidebar's open page is marked only where the list stays beside the page (iPad).
        private func isSelected(_ page: IOSPage) -> Bool {
            marksSelection && selection == page
        }

        /// The condition no tunnel owns, once for the whole app (#31): waiting, interrupted or a failure naming no profile.
        @ViewBuilder private var noticeSection: some View {
            if let notice = model.statusNotice {
                Section {
                    VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                        Text(notice.title).font(IOSDesign.body.weight(.semibold))
                        Text(notice.detail).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("wgex.status.notice")
                    if notice.action == .checkAgain {
                        Button("Check Again") { Task { await model.checkStatusAgain() } }
                            .accessibilityIdentifier("wgex.status.checkAgain")
                    }
                }
            }
        }

        /// Setup left for later, and a kill switch that could not be saved. Both stay until dealt with.
        @ViewBuilder private var migrationNoticeSection: some View {
            let known = model.profiles.map(\.id)
            let failed = IOSMigrationHome.failedKillSwitchCount(model.migration, knownIDs: known)
                + (model.firstTunnelOffer?.failed.filter { known.contains($0) }.count ?? 0)
            if offersFinish || failed > 0 {
                Section {
                    if offersFinish {
                        VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                            Text(PlatformStrings.migrationUnfinishedTitle).font(IOSDesign.body.weight(.semibold))
                            Text(PlatformStrings.migrationUnfinishedDetail).font(IOSDesign.footer)
                                .foregroundStyle(IOSDesign.textSecondary)
                        }
                        .accessibilityElement(children: .combine)
                        Button(PlatformStrings.migrationFinishSettingUp, action: finishSettingUp)
                            .accessibilityIdentifier("wgex.migration.finishSettingUp.notice")
                    }
                    if failed > 0 {
                        VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                            Text(PlatformStrings.migrationKillSwitchNotSavedTitle).font(IOSDesign.body.weight(.semibold))
                            Text(PlatformStrings.migrationKillSwitchNotSaved).font(IOSDesign.footer)
                                .foregroundStyle(IOSDesign.textSecondary)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("wgex.migration.killSwitchNotSaved")
                    }
                }
            }
        }

        private var tunnelsSection: some View {
            Section {
                if model.profiles.isEmpty, model.unreadableTunnels.isEmpty {
                    Text(PlatformStrings.addAConfigurationMadeForThisDevice).foregroundStyle(IOSDesign.textSecondary)
                        .iosCardRow(.only)
                }
                ForEach(Array(model.profiles.enumerated()), id: \.element.id) { index, profile in
                    NavigationLink(value: IOSPage.tunnel(profile.id)) { tunnelLabel(profile) }
                        .accessibilityIdentifier("wgex.tunnel.row.\(profile.id.uuidString)")
                        .iosCardRow(
                            IOSCardRowPosition(index: index, count: model.profiles.count),
                            selected: isSelected(.tunnel(profile.id)),
                        )
                }
                .onDelete { requestDelete(at: $0) }
                .onMove { model.moveProfiles(from: $0, to: $1) }
            } header: {
                IOSFirstScreenHeading(MacStrings.tunnels).iosListHeader()
            }
        }

        /// Stored tunnels this version cannot read: named, never opened or started, and kept until the person deletes them.
        @ViewBuilder private var unreadableSection: some View {
            if !model.unreadableTunnels.isEmpty {
                Section {
                    ForEach(model.unreadableTunnels) { tunnel in
                        VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                            Text(verbatim: tunnel.title).font(IOSDesign.body.weight(.semibold)).lineLimit(1).truncationMode(.middle)
                            Text(PlatformStrings.unreadableTunnelNote).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("wgex.tunnel.unreadable.\(tunnel.id.uuidString)")
                        Button(MacStrings.deleteTunnel, role: .destructive) { unreadableDeletion = tunnel }
                            .disabled(model.isBusy)
                            .accessibilityIdentifier("wgex.tunnel.unreadable.delete.\(tunnel.id.uuidString)")
                    }
                }
            }
        }

        /// The name, truncated in the middle so both ends of a long name stay visible, with the state word kept whole
        /// beside it; at accessibility text sizes the name takes up to three lines with the word under it.
        /// A tunnel whose private key is not in the Keychain says so under its name; it cannot be started (see `IOSAppState`).
        private func tunnelLabel(_ profile: TunnelProfile) -> some View {
            VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                tunnelLine(profile)
                if model.keyIsMissing(profile.id) {
                    Text(PlatformStrings.keyMissing).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                        .accessibilityIdentifier("wgex.tunnel.keyMissing.\(profile.id.uuidString)")
                }
            }
        }

        @ViewBuilder private func tunnelLine(_ profile: TunnelProfile) -> some View {
            let word = IOSTunnelPagePresentation.listWord(
                profileID: profile.id, status: model.status,
                activeProfileID: model.activeProfileID, userInitiated: model.userInitiated,
                report: model.reportState,
            )
            if typeSize.isAccessibilitySize {
                VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                    Text(profile.name).foregroundStyle(IOSDesign.text).lineLimit(3).truncationMode(.middle)
                    if let word {
                        Text(word).foregroundStyle(IOSDesign.textSecondary).monospacedDigit()
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                HStack(spacing: IOSDesign.Space.medium) {
                    Text(profile.name).foregroundStyle(IOSDesign.text).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: IOSDesign.Space.small)
                    if let word {
                        Text(word).foregroundStyle(IOSDesign.textSecondary).monospacedDigit().lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .layoutPriority(1)
                    }
                }
            }
        }

        private var settingsSection: some View {
            Section {
                let rows = settingsPages.count + (offersFinish ? 1 : 0)
                ForEach(Array(settingsPages.enumerated()), id: \.offset) { index, entry in
                    NavigationLink(value: entry.page) { Text(entry.title).foregroundStyle(IOSDesign.text) }
                        .iosCardRow(IOSCardRowPosition(index: index, count: rows), selected: isSelected(entry.page))
                }
                if offersFinish {
                    Button(PlatformStrings.migrationFinishSettingUp, action: finishSettingUp)
                        .accessibilityIdentifier("wgex.migration.finishSettingUp")
                        .foregroundStyle(IOSDesign.accent)
                        .iosCardRow(IOSCardRowPosition(index: settingsPages.count, count: rows))
                }
            } header: {
                IOSFirstScreenHeading(PlatformStrings.settingsGroup).iosListHeader()
            }
        }

        private var addSection: some View {
            Section {
                Button(MacStrings.addTunnel, action: add)
                    .accessibilityIdentifier("wgex.addProfile")
                    .foregroundStyle(IOSDesign.accent)
                    .iosCardRow(.only)
            } footer: {
                if let message = model.operationMessage {
                    Text(message).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary).iosListHeader()
                }
            }
        }
    }
#endif
