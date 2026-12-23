// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(iOS)
    import SwiftUI
    import WGEXCore

    // MARK: Self-test

    /// Runs the first-connect self-test of a migrated tunnel while the app is in the foreground. The run is tied to the
    /// foreground and to the tunnel that is on: leaving either cancels it (an interruption, nothing judged) and coming back
    /// starts it again from the beginning, so a suspended app never leaves the tunnel half-judged.
    private struct IOSFirstConnectTester<Model: IOSAppState>: ViewModifier {
        let model: Model
        let isEnabled: Bool
        @State private var start = IOSMigrationConnectionStart()
        @Environment(\.scenePhase) private var scenePhase

        private var runningID: UUID? {
            guard let id = model.activeProfileID, model.isTunnelOn(id) else { return nil }
            return id
        }

        private var isActive: Bool {
            if case .active = model.status.phase { return true }
            return false
        }

        private var toTest: UUID? {
            guard isEnabled else { return nil }
            let active = isActive
            return IOSSelfTestGate.tunnelToTest(
                progress: model.migration, runningID: runningID, isActive: active,
                reportIsCurrent: model.reportState == .current, inForeground: scenePhase == .active,
                connectionStart: start.start(for: runningID), knownIDs: model.profiles.map(\.id),
            )
        }

        func body(content: Content) -> some View {
            content
                // The connection began when the system says so, not when this window first saw the tunnel on.
                .task(id: IOSConnectionStartKey(id: runningID, isActive: isActive)) {
                    start.observe(on: runningID)
                    if let id = runningID, isActive {
                        // The start is published only once the lookup has answered, nil included.
                        let date = await model.connectedDate(of: id)
                        if !Task.isCancelled { start.resolve(on: id, now: .now, connectedAt: date) }
                    }
                }
                .task(id: toTest) {
                    guard let id = toTest, let began = start.start(for: id) else { return }
                    await model.runSelfTest(id, connectionStart: began)
                }
        }
    }

    /// What a window re-reads the system's connected date on: another tunnel, or the same one becoming connected.
    internal struct IOSConnectionStartKey: Hashable {
        internal let id: UUID?
        internal let isActive: Bool
    }

    /// The first connection of one tunnel, as rows: the running test, the restart for the kill switch, and the notice of a
    /// failed test. It stands on the tunnel's page and on the last page of setup, where the person turned the tunnel on.
    internal struct IOSFirstConnectRows<Model: IOSAppState>: View {
        internal let model: Model
        internal let profileID: UUID

        internal var body: some View {
            if model.selfTestProfileID == profileID, let progress = model.selfTestProgress {
                VStack(alignment: .leading, spacing: IOSDesign.Space.small) {
                    HStack {
                        ProgressView()
                        Text(PlatformStrings.selfTestTitle).font(IOSDesign.body.weight(.semibold))
                    }
                    Text(PlatformStrings.selfTestRunning).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    ForEach(Array(PlatformStrings.selfTestRows(progress).enumerated()), id: \.offset) { _, row in
                        LabeledContent(row.title, value: row.state).font(IOSDesign.footer)
                    }
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("wgex.selfTest.progress")
            }
            if model.killSwitchRestartingID == profileID {
                HStack {
                    ProgressView()
                    Text(PlatformStrings.killSwitchTurningOn).font(IOSDesign.body.weight(.semibold))
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("wgex.killSwitch.restarting")
            }
            if let failure = model.selfTestFailure, failure.profileID == profileID {
                VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                    Text(PlatformStrings.selfTestFailedTitle).font(IOSDesign.body.weight(.semibold))
                    Text(PlatformStrings.selfTestFailureMessage(
                        failure.failure, disconnected: failure.disconnected,
                        fromWireGuard: model.migration?.isFromWireGuard ?? false,
                    ))
                    .font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("wgex.selfTest.failure")
                IOSServerHelpButton(model: model, profileID: profileID)
                Button(PlatformStrings.selfTestDismiss) { model.dismissSelfTestFailure() }
                    .accessibilityIdentifier("wgex.selfTest.dismiss")
            }
        }
    }

    /// Everything a tunnel's page says about its connection under the switch: another VPN took over, the first connection,
    /// and a server that has not answered.
    internal struct IOSTunnelNotices<Model: IOSAppState>: View {
        internal let model: Model
        internal let profile: TunnelProfile
        /// The tunnel has been on for a while without a handshake (see `iosReplyWatcher`).
        internal let noReply: Bool

        internal var body: some View {
            IOSTakeoverSection(model: model, profileID: profile.id)
            if model.hasFirstConnectNotice(for: profile.id) {
                Section { IOSFirstConnectRows(model: model, profileID: profile.id) }
            } else if noReply {
                Section {
                    VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                        Text(PlatformStrings.noReplyTitle).font(IOSDesign.body.weight(.semibold))
                        Text(IOSImportOutcome.staysQuiet(profile) ? PlatformStrings.noReplyQuietNote : PlatformStrings.noReplyNote)
                            .font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("wgex.tunnel.noReply")
                    IOSServerHelpButton(model: model, profileID: profile.id)
                }
            }
        }
    }

    /// Sets `noReply` once the tunnel has been on for 15 seconds and its own samples show no handshake, and clears it with the
    /// first one. The page that shows it samples the tunnel; nothing is read here.
    private struct IOSReplyWatcher<Model: IOSAppState>: ViewModifier {
        let model: Model
        let profileID: UUID
        @Binding var noReply: Bool

        private var isWaiting: Bool {
            guard model.activeProfileID == profileID, model.reportState == .current, case .active = model.status.phase,
                  model.statisticsProfileID == profileID, let sample = model.statistics else { return false }
            return !sample.peers.contains { $0.lastHandshake != nil }
        }

        func body(content: Content) -> some View {
            content.task(id: isWaiting) {
                noReply = false
                guard isWaiting else { return }
                try? await Task.sleep(for: .seconds(15))
                if !Task.isCancelled { noReply = true }
            }
        }
    }

    /// The first screen's one row about a first connection. It says only that a test runs or failed and opens the tunnel's
    /// page, which shows the rest.
    internal struct IOSFirstConnectListSection<Model: IOSAppState>: View {
        internal let model: Model

        private var row: (id: UUID, title: String, note: String?)? {
            if let id = model.selfTestProfileID {
                return (id, PlatformStrings.selfTestTitle, PlatformStrings.selfTestRunningNote)
            }
            if let id = model.killSwitchRestartingID {
                return (id, PlatformStrings.killSwitchTurningOn, nil)
            }
            if let failure = model.selfTestFailure {
                return (failure.profileID, PlatformStrings.selfTestFailedTitle, PlatformStrings.selfTestFailedNote)
            }
            return nil
        }

        internal var body: some View {
            if let row, let name = model.profiles.first(where: { $0.id == row.id })?.name {
                Section {
                    NavigationLink(value: IOSPage.tunnel(row.id)) {
                        VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                            Text(row.title).font(IOSDesign.body.weight(.semibold)).foregroundStyle(IOSDesign.text)
                            Text(name).foregroundStyle(IOSDesign.text).lineLimit(1).truncationMode(.middle)
                            if let note = row.note {
                                Text(note).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                            }
                        }
                    }
                    .accessibilityIdentifier("wgex.firstConnect.row")
                    .iosCardRow(.only)
                }
            }
        }
    }

    // MARK: First tunnel's kill switch

    /// Offers the kill switch once, as one switch off by default, at the first tunnel added outside the migration, or for the
    /// tunnels of a set-up that was stopped. Turning it on shows the same warning sheet as everywhere. The choice is applied
    /// after a tunnel's first successful connection.
    private struct IOSFirstTunnelOfferModifier<Model: IOSAppState>: ViewModifier {
        let model: Model
        let sheetOpen: Bool
        @State private var sawEmptyList = false
        @State private var asking = false
        @State private var killSwitchOn = false
        @State private var warning = false
        @State private var tunnels: [UUID] = []

        private var due: Bool {
            IOSFirstTunnelOffer.isDue(
                offer: model.firstTunnelOffer, sawEmptyList: sawEmptyList || model.listWasEmptyWhenRead,
                profileIDs: model.profiles.map(\.id), migration: model.migration, onboardingComplete: model.onboardingComplete,
                restorationPending: model.restorationPending, addSheetOpen: sheetOpen, editorOpen: model.editor != nil,
            )
        }

        func body(content: Content) -> some View {
            content
                // Only a list that was empty once the stored tunnels were read can have its first tunnel added. The model records
                // the empty list it read; this adds a list emptied later in the session.
                .onChange(of: model.profiles.isEmpty && !model.restorationPending, initial: true) { _, empty in
                    if empty { sawEmptyList = true }
                }
                .onChange(of: due, initial: true) { _, due in
                    guard due, !asking else { return }
                    tunnels = IOSFirstTunnelOffer.tunnels(profileIDs: model.profiles.map(\.id), migration: model.migration)
                    killSwitchOn = false
                    asking = true
                }
                .sheet(isPresented: $asking) {
                    NavigationStack {
                        ScrollView {
                            VStack(alignment: .leading, spacing: IOSDesign.Space.detail) {
                                Text(PlatformStrings.firstTunnelKillSwitchTitle)
                                    .font(IOSDesign.sheetTitle)
                                    .accessibilityAddTraits(.isHeader)
                                Text(PlatformStrings.firstTunnelKillSwitchBody).font(IOSDesign.body)
                                    .foregroundStyle(IOSDesign.textSecondary)
                                IOSKillSwitchRows(isOn: killSwitchOn, setOn: { on in
                                    if on { warning = true } else { killSwitchOn = false }
                                })
                                Button(PlatformStrings.firstTunnelKillSwitchDone, action: answer)
                                    .buttonStyle(.borderedProminent).prominentTint()
                                    .accessibilityIdentifier("wgex.firstTunnel.killSwitch.done")
                            }
                            .padding(IOSDesign.Space.page)
                        }
                        .background(IOSDesign.pageBackground)
                    }
                    .tint(IOSDesign.accent)
                    .interactiveDismissDisabled()
                    .sheet(isPresented: $warning) {
                        WarningSheet(content: .forceAllTraffic, onConfirm: {
                            killSwitchOn = true; warning = false
                        }, onCancel: { warning = false })
                    }
                }
        }

        private func answer() {
            let killSwitch = killSwitchOn, tunnels = tunnels
            asking = false
            Task { await model.answerFirstTunnelOffer(killSwitch: killSwitch, for: tunnels) }
        }
    }

    public extension IOSAppState {
        /// Keeps the answer to the first tunnel's question and saves it at once, so it is not asked again. On is applied to each
        /// of the tunnels after its first successful connection (`applyPendingKillSwitch`).
        func answerFirstTunnelOffer(killSwitch: Bool, for tunnels: [UUID]) async {
            if !tunnels.isEmpty { firstTunnelOffer = IOSFirstTunnelOffer(killSwitch: killSwitch, tunnels: tunnels) }
            await savePreferences()
        }
    }

    // MARK: Takeover

    /// The warning that another VPN reappeared, with the one action that turns WGEX back on.
    internal struct IOSTakeoverSection<Model: IOSAppState>: View {
        internal let model: Model
        /// On a tunnel's page, that tunnel: only its own warning shows there. Nil on the list, which shows any.
        internal var profileID: UUID?

        internal var body: some View {
            if let notice = model.takeoverNotice, profileID == nil || notice.profileID == profileID,
               let name = model.profiles.first(where: { $0.id == notice.profileID })?.name
            {
                Section {
                    if profileID == nil {
                        // The page's form draws its own cards; the list's rows take theirs here.
                        IOSListCardRows { rows(notice, name: name) }
                    } else {
                        rows(notice, name: name)
                    }
                }
            }
        }

        @ViewBuilder private func rows(_ notice: IOSVPNTakeover.Notice, name: String) -> some View {
            VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                Label(PlatformStrings.takeoverTitle, systemImage: "exclamationmark.triangle")
                    .font(IOSDesign.body.weight(.semibold))
                Text(PlatformStrings.takeoverDetail(notice.cause, tunnelName: name))
                    .font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("wgex.takeover.notice")
            Button(PlatformStrings.takeoverAction) {
                Task {
                    await model.setTunnel(notice.profileID, on: true)
                    await model.checkTakeover()
                }
            }
            .accessibilityIdentifier("wgex.takeover.reenable")
        }
    }

    /// Checks when the app comes to the foreground and on every VPN status and configuration change; there are no timers.
    private struct IOSTakeoverWatcher<Model: IOSAppState>: ViewModifier {
        let model: Model
        @Environment(\.scenePhase) private var scenePhase

        func body(content: Content) -> some View {
            content
                .task(id: model.restorationPending) {
                    guard !model.restorationPending else { return }
                    await model.watchTakeover()
                }
                .onChange(of: scenePhase) { _, phase in
                    if phase == .active { Task { await model.checkTakeover() } }
                }
                // The check ignores a tunnel the app is changing itself; it is read again once that ends.
                .onChange(of: model.isBusy) { _, busy in
                    if !busy { Task { await model.checkTakeover() } }
                }
        }
    }

    // MARK: Refused files

    /// A refused file has no review, so without this the app would only come forward and say nothing.
    private struct IOSRefusedFileAlert<Model: IOSAppState>: ViewModifier {
        let model: Model
        let isBlocked: Bool

        func body(content: Content) -> some View {
            content.alert(PlatformStrings.refusedFileTitle, isPresented: Binding(
                get: { !isBlocked && model.refusedFile != nil }, set: { if !$0 { model.dismissRefusedFile() } },
            )) {
                Button(PlatformStrings.migrationCleanupDismiss, role: .cancel) {}
            } message: {
                Text(model.refusedFile ?? "")
            }
        }
    }

    internal extension View {
        /// Sets `noReply` when this tunnel is on and its server has not answered; see the watcher for the rules.
        func iosReplyWatcher(model: some IOSAppState, profileID: UUID, noReply: Binding<Bool>) -> some View {
            modifier(IOSReplyWatcher(model: model, profileID: profileID, noReply: noReply))
        }
    }

    public extension View {
        /// Tests a migrated tunnel after its first connection; see the tester for the rules. The window and the setup screen
        /// over it both carry it, and `isEnabled` leaves it to the one that is showing.
        func iosFirstConnectTest(model: some IOSAppState, isEnabled: Bool = true) -> some View {
            modifier(IOSFirstConnectTester(model: model, isEnabled: isEnabled))
        }

        /// Offers the kill switch once at the first tunnel a person adds outside the migration.
        func iosFirstTunnelOffer(model: some IOSAppState, sheetOpen: Bool) -> some View {
            modifier(IOSFirstTunnelOfferModifier(model: model, sheetOpen: sheetOpen))
        }

        /// Says why a file opened from another app was refused, once nothing else is on screen (`isBlocked`).
        func iosRefusedFileAlert(model: some IOSAppState, isBlocked: Bool) -> some View {
            modifier(IOSRefusedFileAlert(model: model, isBlocked: isBlocked))
        }

        /// Warns when another VPN took over from WGEX's tunnel.
        func iosTakeoverWatcher(model: some IOSAppState) -> some View {
            modifier(IOSTakeoverWatcher(model: model))
        }
    }
#endif
