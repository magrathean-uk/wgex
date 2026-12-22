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

    /// The test's visible progress, and the notice of a failed test with the three steps back to WireGuard.
    internal struct IOSSelfTestSection<Model: IOSAppState>: View {
        internal let model: Model

        internal var body: some View {
            if let progress = model.selfTestProgress {
                Section {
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
            }
            if model.killSwitchRestarting {
                Section {
                    HStack {
                        ProgressView()
                        Text(PlatformStrings.killSwitchTurningOn).font(IOSDesign.body.weight(.semibold))
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("wgex.killSwitch.restarting")
                }
            }
            if let failure = model.selfTestFailure {
                Section {
                    VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                        Text(PlatformStrings.selfTestFailedTitle).font(IOSDesign.body.weight(.semibold))
                        Text(PlatformStrings.selfTestFailureMessage(failure.failure, disconnected: failure.disconnected))
                            .font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("wgex.selfTest.failure")
                    Button(PlatformStrings.selfTestDismiss) { model.dismissSelfTestFailure() }
                        .accessibilityIdentifier("wgex.selfTest.dismiss")
                }
            }
        }
    }

    // MARK: First tunnel's kill switch

    /// Offers the kill switch once, as one switch off by default, at the first tunnel added outside the migration. Turning it
    /// on shows the same warning sheet as everywhere. The choice is applied after the tunnel's first successful connection.
    private struct IOSFirstTunnelOfferModifier<Model: IOSAppState>: ViewModifier {
        let model: Model
        let sheetOpen: Bool
        @State private var sawEmptyList = false
        @State private var asking = false
        @State private var killSwitchOn = false
        @State private var warning = false
        @State private var tunnel: UUID?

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
                    tunnel = model.profiles.first?.id
                    killSwitchOn = false
                    asking = true
                }
                .sheet(isPresented: $asking) {
                    NavigationStack {
                        ScrollView {
                            VStack(alignment: .leading, spacing: IOSDesign.Space.detail) {
                                Text(PlatformStrings.firstTunnelKillSwitchTitle)
                                    .font(.system(size: IOSDesign.TypeSize.welcome, weight: .bold))
                                    .accessibilityAddTraits(.isHeader)
                                Text(PlatformStrings.firstTunnelKillSwitchBody).font(IOSDesign.body)
                                    .foregroundStyle(IOSDesign.textSecondary)
                                IOSKillSwitchRows(isOn: killSwitchOn, setOn: { on in
                                    if on { warning = true } else { killSwitchOn = false }
                                })
                                Button(PlatformStrings.firstTunnelKillSwitchDone, action: answer)
                                    .buttonStyle(.borderedProminent)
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
            if let tunnel { model.firstTunnelOffer = IOSFirstTunnelOffer(killSwitch: killSwitchOn, tunnel: tunnel) }
            asking = false
            Task { await model.savePreferences() }
        }
    }

    // MARK: Takeover

    /// The warning that another VPN reappeared, with the one action that turns WGEX back on.
    internal struct IOSTakeoverSection<Model: IOSAppState>: View {
        internal let model: Model

        internal var body: some View {
            if let notice = model.takeoverNotice, let name = model.profiles.first(where: { $0.id == notice.profileID })?.name {
                Section {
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

    public extension View {
        /// Tests a migrated tunnel after its first connection; see the tester for the rules.
        func iosFirstConnectTest(model: some IOSAppState) -> some View {
            modifier(IOSFirstConnectTester(model: model))
        }

        /// Offers the kill switch once at the first tunnel a person adds outside the migration.
        func iosFirstTunnelOffer(model: some IOSAppState, sheetOpen: Bool) -> some View {
            modifier(IOSFirstTunnelOfferModifier(model: model, sheetOpen: sheetOpen))
        }

        /// Warns when another VPN took over from WGEX's tunnel.
        func iosTakeoverWatcher(model: some IOSAppState) -> some View {
            modifier(IOSTakeoverWatcher(model: model))
        }
    }
#endif
