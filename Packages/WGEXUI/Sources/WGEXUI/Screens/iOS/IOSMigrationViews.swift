// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(iOS)
    import Network
    import Observation
    import SwiftUI
    import WGEXCore

    /// Watches the system's network path for a VPN-like interface while the Turn off WireGuard step is on screen. It reads
    /// the path on appearance, on each path update and on Check Again, never on a timer. What it reports is a hint only.
    @MainActor @Observable
    internal final class IOSVPNHintWatcher {
        internal private(set) var seemsOn = false
        @ObservationIgnored private var monitor: NWPathMonitor?

        internal func start() {
            stop()
            let monitor = NWPathMonitor()
            monitor.pathUpdateHandler = { [weak self] path in
                let names = path.availableInterfaces.map(\.name)
                let other = path.usesInterfaceType(.other)
                Task { @MainActor in self?.seemsOn = IOSVPNHint.seemsActive(interfaceNames: names, usesOtherInterface: other) }
            }
            monitor.start(queue: DispatchQueue(label: "wgex.migration.vpn-hint"))
            self.monitor = monitor
        }

        internal func stop() {
            monitor?.cancel()
            monitor = nil
        }
    }

    /// Bring your WireGuard tunnels: the export instruction and the sources, then whether the tunnels come from the WireGuard
    /// app. Nothing here connects.
    internal struct IOSBringTunnelsRows: View {
        internal let importedNames: [String]
        @Binding internal var origin: IOSMigrationProgress.Origin
        internal let choose: (IOSImportSource) -> Void

        internal var body: some View {
            VStack(alignment: .leading, spacing: IOSDesign.Space.medium) {
                Button(PlatformStrings.migrationChooseFiles, systemImage: "folder") { choose(.files) }
                    .accessibilityIdentifier("wgex.migration.files")
                Button(PlatformStrings.scanQRCode, systemImage: "qrcode.viewfinder") { choose(.scan) }
                    .accessibilityIdentifier("wgex.migration.scan")
                Button(PlatformStrings.pasteConfiguration, systemImage: "doc.on.clipboard") { choose(.paste) }
                    .accessibilityIdentifier("wgex.migration.paste")
                if importedNames.isEmpty {
                    Text(PlatformStrings.migrationNoneAdded).foregroundStyle(IOSDesign.textSecondary)
                } else {
                    Label(PlatformStrings.migrationAddedCount(importedNames.count), systemImage: "checkmark.circle")
                    Text(importedNames.joined(separator: ", ")).foregroundStyle(IOSDesign.textSecondary)
                    Text(PlatformStrings.migrationOriginQuestion).font(IOSDesign.body.weight(.semibold))
                        .fixedSize(horizontal: false, vertical: true)
                    answer(.wireGuardApp, PlatformStrings.migrationOriginYes)
                        .accessibilityIdentifier("wgex.migration.originWireGuard")
                    answer(.elsewhere, PlatformStrings.migrationOriginNo)
                        .accessibilityIdentifier("wgex.migration.originElsewhere")
                }
            }
            .buttonStyle(.bordered)
            .frame(maxWidth: .infinity, alignment: .leading)
        }

        private func answer(_ value: IOSMigrationProgress.Origin, _ title: String) -> some View {
            Button(title, systemImage: origin == value ? "checkmark.circle.fill" : "circle") { origin = value }
                .accessibilityAddTraits(origin == value ? .isSelected : [])
        }
    }

    /// Connect now: a switch for each tunnel that was brought in, then its first-connection test.
    internal struct IOSConnectNowRows<Model: IOSAppState>: View {
        internal let model: Model
        internal let tunnels: [TunnelProfile]
        @State private var switching: IOSTunnelSwitching?

        internal var body: some View {
            VStack(alignment: .leading, spacing: IOSDesign.Space.groupGap) {
                IOSCardRows {
                    ForEach(tunnels) { tunnel in
                        Toggle(isOn: Binding(
                            get: { model.isTunnelOn(tunnel.id) },
                            set: { model.turn(tunnel.id, on: $0, asking: $switching) },
                        )) {
                            Text(tunnel.name).lineLimit(1).truncationMode(.middle)
                            if let note = note(tunnel) {
                                Text(note)
                            }
                        }
                        .disabled(model.isBusy || model.keyIsMissing(tunnel.id))
                        .accessibilityIdentifier("wgex.setup.connect.\(tunnel.id.uuidString)")
                    }
                }
                ForEach(tunnels.filter { model.hasFirstConnectNotice(for: $0.id) }) { tunnel in
                    IOSCardRows { IOSFirstConnectRows(model: model, profileID: tunnel.id) }
                }
                if let message = model.listedOperationMessage {
                    Text(message).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                }
            }
            .font(IOSDesign.body).foregroundStyle(IOSDesign.text)
            .toggleStyle(IOSRowToggleStyle())
            .labeledContentStyle(IOSRowLabeledContentStyle())
            .buttonStyle(.borderless)
            .iosSwitchDecision(model: model, switching: $switching)
        }

        /// The state word, as on the list, or why the tunnel cannot be turned on.
        private func note(_ tunnel: TunnelProfile) -> String? {
            if model.keyIsMissing(tunnel.id) { return PlatformStrings.keyMissing }
            return IOSTunnelPagePresentation.listWord(
                profileID: tunnel.id, status: model.status, activeProfileID: model.activeProfileID,
                userInitiated: model.userInitiated, report: model.reportState,
            )
        }
    }

    /// Turn off WireGuard: two confirmations the person must make, and a hint beside them.
    internal struct IOSTurnOffRows: View {
        @Binding internal var confirmation: IOSTurnOffConfirmation
        internal let hint: IOSVPNHintWatcher

        internal var body: some View {
            VStack(alignment: .leading, spacing: IOSDesign.Space.medium) {
                Toggle(PlatformStrings.migrationTunnelOffToggle, isOn: $confirmation.tunnelOff)
                    .accessibilityIdentifier("wgex.migration.tunnelOff")
                Toggle(PlatformStrings.migrationOnDemandOffToggle, isOn: $confirmation.onDemandOff)
                    .accessibilityIdentifier("wgex.migration.onDemandOff")
                if hint.seemsOn {
                    Label(PlatformStrings.migrationVPNHint, systemImage: "questionmark.circle")
                        .foregroundStyle(IOSDesign.textSecondary)
                }
                Button(PlatformStrings.migrationCheckAgain) { hint.start() }
                    .buttonStyle(.bordered)
            }
            .task { hint.start() }
            .onDisappear { hint.stop() }
        }
    }

    /// The kill switch offer: one switch, off by default, with the local-network warning always visible.
    internal struct IOSKillSwitchRows: View {
        internal let isOn: Bool
        internal let setOn: (Bool) -> Void

        internal var body: some View {
            VStack(alignment: .leading, spacing: IOSDesign.Space.medium) {
                Toggle(PlatformStrings.migrationKillSwitchToggle, isOn: Binding(get: { isOn }, set: { setOn($0) }))
                    .accessibilityIdentifier("wgex.migration.killSwitch")
                Text(PlatformStrings.migrationKillSwitchWarning).foregroundStyle(IOSDesign.textSecondary)
            }
        }
    }

    /// Finish Later on every step that brings tunnels in, and Stop Migration once a migration is under way.
    internal struct IOSMigrationExits: View {
        internal let offersStop: Bool
        internal let finishLater: () -> Void
        internal let stop: () -> Void
        @State private var confirmingStop = false

        internal var body: some View {
            HStack {
                Button(PlatformStrings.migrationFinishLater, action: finishLater)
                    .accessibilityIdentifier("wgex.migration.finishLater")
                Spacer()
                if offersStop {
                    Button(PlatformStrings.migrationStop, role: .destructive) { confirmingStop = true }
                        .accessibilityIdentifier("wgex.migration.stop")
                }
            }
            .confirmationDialog(PlatformStrings.migrationStopTitle, isPresented: $confirmingStop, titleVisibility: .visible) {
                Button(PlatformStrings.migrationStop, role: .destructive, action: stop)
                Button(MacStrings.cancel, role: .cancel) {}
            } message: {
                Text(PlatformStrings.migrationStopMessage)
            }
        }
    }

    /// The one-time suggestion once every tunnel of a finished migration has passed its first-connection test.
    private struct IOSMigrationCleanupSuggestion<Model: IOSAppState>: ViewModifier {
        let model: Model
        @State private var showing = false

        private var due: Bool {
            var connectedID: UUID?
            if case .active = model.status.phase, model.reportState == .current { connectedID = model.activeProfileID }
            return model.migration?.suggestsCleanup(connectedID: connectedID, knownIDs: model.profiles.map(\.id)) ?? false
        }

        func body(content: Content) -> some View {
            content
                .onChange(of: due, initial: true) { _, due in
                    if due { showing = true }
                }
                .alert(PlatformStrings.migrationCleanupTitle, isPresented: $showing) {
                    // Recorded when it is read, so advice that never came up is given at the next connection.
                    Button(PlatformStrings.migrationCleanupDismiss, role: .cancel) {
                        model.migration?.shownSuggestion()
                        Task { await model.savePreferences() }
                    }
                } message: {
                    Text(message)
                }
        }

        private var message: String {
            guard let progress = model.migration else { return "" }
            let brought = Set(progress.imported(in: model.profiles.map(\.id)))
            return PlatformStrings.migrationCleanupMessage(
                tested: model.profiles.filter { brought.contains($0.id) }.map(\.name),
                leftOut: progress.stillLeftOut(knownNames: model.profiles.map(\.name)),
            )
        }
    }

    /// Saves the kill switch on a migrated tunnel after its first successful connection: the tunnel is connected on a
    /// current report and shows a handshake newer than the start of this connection. Each tunnel is tried once per launch,
    /// so a failed save stays marked and is retried at the next launch. Sampling runs only while a save is waiting.
    private struct IOSMigrationKillSwitchApplier<Model: IOSAppState>: ViewModifier {
        let model: Model
        let isEnabled: Bool
        @State private var start = IOSMigrationConnectionStart()

        private struct Check: Equatable {
            var observation: IOSMigrationKillSwitch.Observation
            var pending: [UUID]
            var untested: Set<UUID>
            /// Busy with another change, or the other of the two windows is showing.
            var held: Bool
            /// The connection's start, so the check runs again when the system's connected date answers.
            var began: Date?
        }

        /// The tunnel that is up or on its way up.
        private var runningID: UUID? {
            guard let id = model.activeProfileID, model.isTunnelOn(id) else { return nil }
            return id
        }

        private var check: Check {
            Check(
                observation: model.killSwitchObservation, pending: model.killSwitchPending, untested: model.killSwitchUntested,
                held: model.isBusy || model.editor != nil || !isEnabled, began: start.start(for: model.activeProfileID),
            )
        }

        /// Samples only while the tunnel that is up still waits for its kill switch.
        private var waiting: Bool { isEnabled && model.killSwitchAwaitsSample }

        func body(content: Content) -> some View {
            content
                .task(id: IOSConnectionStartKey(id: runningID, isActive: model.killSwitchObservation.isActive)) {
                    start.observe(on: runningID)
                    if let id = runningID, model.killSwitchObservation.isActive {
                        // The start is published only once the lookup has answered, nil included.
                        let date = await model.connectedDate(of: id)
                        if !Task.isCancelled { start.resolve(on: id, now: .now, connectedAt: date) }
                    }
                }
                .onChange(of: check, initial: true) { _, check in
                    guard !check.held else { return }
                    Task { await applyIfDue() }
                }
                .task(id: waiting) {
                    if waiting { await model.watchStatistics() }
                }
        }

        private func applyIfDue() async {
            let began = start.start(for: model.activeProfileID)
            guard let id = model.claimKillSwitchDue(connectionStart: began) else { return }
            await model.applyPendingKillSwitch(to: id)
        }
    }

    /// Which tunnel's kill switch is due, and saving it. The applier only says when to ask, so tests reach the rest here.
    public extension IOSAppState {
        /// Every tunnel waiting for its kill switch: the migration's, and the first tunnel's offer.
        internal var killSwitchPending: [UUID] {
            (migration?.killSwitchPending ?? []) + (firstTunnelOffer?.pending ?? [])
        }

        /// Migrated tunnels that have not passed the self-test; the kill switch is never saved under a test that may fail.
        internal var killSwitchUntested: Set<UUID> {
            guard let progress = migration else { return [] }
            return Set(profiles.map(\.id).filter { progress.selfTestDue(for: $0) })
        }

        internal var killSwitchObservation: IOSMigrationKillSwitch.Observation {
            var active = false
            if case .active = status.phase { active = true }
            let handshake = statistics?.peers.compactMap(\.lastHandshake).max() ?? status.health.lastHandshake
            let id = activeProfileID
            return .init(
                profileID: id, isActive: active && id.map { isTunnelOn($0) } == true,
                reportIsCurrent: reportState == .current, handshake: handshake,
            )
        }

        /// The tunnel whose kill switch should be saved now; see `IOSMigrationKillSwitch.due`.
        func killSwitchDue(connectionStart: Date?, attempted: Set<UUID>) -> UUID? {
            IOSMigrationKillSwitch.due(
                pending: killSwitchPending, untested: killSwitchUntested, observation: killSwitchObservation,
                connectionStart: connectionStart, attempted: attempted, knownIDs: profiles.map(\.id),
            )
        }

        /// The due tunnel, claimed for this launch before any save begins: the window and the setup screen share the claims.
        /// Nothing is claimed while an editor is open: the save restarts the tunnel under a draft that predates it.
        func claimKillSwitchDue(connectionStart: Date?) -> UUID? {
            guard editor == nil else { return nil }
            let due = killSwitchDue(connectionStart: connectionStart, attempted: killSwitchAttempted)
            if let due { killSwitchAttempted.insert(due) }
            return due
        }

        /// Whether a sample of the tunnel that is up could still lead to a save.
        var killSwitchAwaitsSample: Bool {
            guard let id = activeProfileID, isTunnelOn(id), !killSwitchAttempted.contains(id) else { return false }
            return killSwitchPending.contains(id)
        }

        /// Saves the kill switch that was chosen for this tunnel, and restarts the tunnel when it is up, so what the person sees is
        /// what the system enforces. A failed save leaves the tunnel waiting and marked.
        func applyPendingKillSwitch(to id: UUID) async {
            guard let profile = profiles.first(where: { $0.id == id }) else { return }
            if await armKillSwitch(IOSMigrationKillSwitch.armed(profile.protection), for: id) {
                migration?.appliedKillSwitch(to: id)
                firstTunnelOffer?.applied(to: id)
            } else {
                migration?.failedKillSwitch(for: id)
                firstTunnelOffer?.failedSave(for: id)
            }
            await savePreferences()
        }
    }

    public extension View {
        /// Saves a migrated tunnel's kill switch once that tunnel has connected; see the applier for the rules. The window and
        /// the setup screen over it both carry it, and `isEnabled` leaves it to the one that is showing.
        func iosMigrationKillSwitchApplier(model: some IOSAppState, isEnabled: Bool = true) -> some View {
            modifier(IOSMigrationKillSwitchApplier(model: model, isEnabled: isEnabled))
        }

        /// Offers the clean-up suggestion once, after every tunnel of a finished migration has passed its test.
        func iosMigrationCleanupSuggestion(model: some IOSAppState) -> some View {
            modifier(IOSMigrationCleanupSuggestion(model: model))
        }
    }
#endif
