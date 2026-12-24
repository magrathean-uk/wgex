// SPDX-License-Identifier: MIT

#if os(iOS)
    import SwiftUI
    import WGEXCore

    /// First-run setup. It covers the window only once the stored state has been read (see `IOSShellScreen`).
    public struct IOSOnboardingScreen<Model: IOSAppState>: View {
        private let model: Model
        @State private var step: IOSOnboardingStep
        @State private var importing = false
        @State private var editing = false
        @State private var importSource = IOSImportSource.review
        @State private var turnOff = IOSTurnOffConfirmation()
        @State private var killSwitchOn: Bool
        @State private var killSwitchWarning = false
        @State private var resumed = false
        @State private var hint = IOSVPNHintWatcher()

        public init(model: Model) {
            self.model = model
            // A run that was left for later, or interrupted, opens at its saved step with its saved choice.
            _step = State(initialValue: model.migration?.entryStep ?? .welcome)
            _killSwitchOn = State(initialValue: model.migration?.killSwitchChosen ?? false)
        }

        private var imported: [TunnelProfile] {
            guard let progress = model.migration else { return [] }
            let ids = Set(progress.imported(in: model.profiles.map(\.id)))
            return model.profiles.filter { ids.contains($0.id) }
        }

        private var hasImported: Bool { !imported.isEmpty }
        private var fromWireGuard: Bool { model.migration?.isFromWireGuard ?? false }
        private var origin: Binding<IOSMigrationProgress.Origin> {
            Binding(get: { model.migration?.origin ?? .unanswered }, set: { model.migration?.answer($0) })
        }

        public var body: some View {
            NavigationStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: IOSDesign.Space.detail) {
                        stepIndicator
                        if step.showsMark {
                            mark
                        }
                        Text(title).font(IOSDesign.sheetTitle)
                            .foregroundStyle(IOSDesign.text)
                            .accessibilityAddTraits(.isHeader)
                        Text(message).font(IOSDesign.body).foregroundStyle(IOSDesign.textSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                        rows
                        actions
                        if step.isMigrationStep {
                            IOSMigrationExits(offersStop: hasImported && fromWireGuard, finishLater: finishLater, stop: stopMigration)
                        }
                    }
                    .padding(IOSDesign.Space.page)
                    .frame(maxWidth: 470, alignment: .leading)
                    .frame(maxWidth: .infinity)
                }
                .background(IOSDesign.pageBackground)
                // A file dragged onto the Bring tunnels step is imported like a picked file.
                .iosFileDrop { files in
                    guard step == .bringTunnels else { return false }
                    model.importDroppedFiles(files)
                    importSource = .review
                    importing = true
                    return true
                }
                .tint(IOSDesign.accent)
                .navigationTitle("Welcome to WGEX")
                .navigationBarTitleDisplayMode(.inline)
                .sheet(isPresented: $importing, onDismiss: {
                    if model.editor == nil {
                        // A swipe can leave reviews waiting; what they held was not added.
                        model.noteLeftOut()
                        model.cancelImport()
                    } else {
                        editing = true
                    }
                }) {
                    IOSAddTunnelSheet(model: model, initialSource: importSource, installExplained: true, addOnly: true, createEmpty: {
                        model.cancelImport()
                        model.createFromScratch()
                        importing = false
                    }) { importing = false }
                }
                .iosEditorSheet(model: model, isPresented: $editing)
                .task(id: model.restorationPending) { resumeIfNeeded() }
                .iosMigrationKillSwitchApplier(model: model)
                .iosFirstConnectTest(model: model)
                .iosRefusedFileAlert(model: model, isBlocked: importing || editing || killSwitchWarning)
                // A file shared to WGEX during setup is reviewed on the import step, as if it had been chosen there.
                .onChange(of: model.review == nil, initial: true) { _, _ in offerQueuedReview() }
                .onChange(of: step) { _, _ in offerQueuedReview() }
                .onChange(of: editing) { _, _ in offerQueuedReview() }
                .sheet(isPresented: $killSwitchWarning) {
                    WarningSheet(content: .killSwitch, onConfirm: {
                        killSwitchOn = true; killSwitchWarning = false
                    }, onCancel: { killSwitchWarning = false })
                }
            }
            .interactiveDismissDisabled()
        }

        private func offerQueuedReview() {
            if IOSPendingReviewPlan.shouldOfferInSetup(
                hasReview: model.review != nil, step: step, addSheetOpen: importing, editorOpen: editing,
            ) {
                importSource = .review
                importing = true
            }
        }

        private var mark: some View {
            Image(systemName: "network.badge.shield.half.filled")
                .font(.system(size: IOSDesign.TypeSize.welcome))
                .foregroundStyle(IOSDesign.accent)
                .frame(width: 64, height: 64)
                .background(IOSDesign.card, in: .rect(cornerRadius: IOSDesign.Radius.card))
                .overlay {
                    RoundedRectangle(cornerRadius: IOSDesign.Radius.card)
                        .strokeBorder(IOSDesign.cardBorder, lineWidth: IOSDesign.Stroke.card)
                }
        }

        private var stepIndicator: some View {
            HStack(spacing: IOSDesign.Space.small) {
                ForEach(IOSOnboardingStep.sequence(imported: hasImported, fromWireGuard: fromWireGuard), id: \.self) { item in
                    RoundedRectangle(cornerRadius: 2).fill(item == step ? IOSDesign.accent : IOSDesign.hairline)
                        .frame(width: item == step ? 24 : 8, height: 8)
                }
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(stepLabel)
        }

        private var stepLabel: String {
            let count = IOSOnboardingStep.sequence(imported: hasImported, fromWireGuard: fromWireGuard).count
            return OnboardingCopy.stepLabel(index: step.position(imported: hasImported, fromWireGuard: fromWireGuard), count: count)
        }

        private var actions: some View {
            VStack(spacing: IOSDesign.Space.medium) {
                Button(continueTitle, action: advance)
                    .buttonStyle(.borderedProminent).prominentTint()
                    .disabled(!canAdvance)
                if let previous = step.preceding(imported: hasImported, fromWireGuard: fromWireGuard) {
                    Button("Back") { go(to: previous) }.buttonStyle(.bordered)
                }
            }.frame(maxWidth: .infinity)
        }

        /// One line in a card, on the steps that only explain.
        private func card(_ row: some View) -> some View {
            IOSCardRows { row }.font(IOSDesign.body).foregroundStyle(IOSDesign.text)
        }

        private var title: String {
            switch step {
            case .welcome: "Your connection. Your server."
            case .explainVPN: "Allow a VPN connection"
            case .bringTunnels: PlatformStrings.migrationBringTitle
            case .turnOffWireGuard: PlatformStrings.migrationTurnOffTitle
            case .killSwitch: PlatformStrings.migrationKillSwitchTitle
            case .connect: PlatformStrings.connectTitle
            }
        }

        private var message: String {
            switch step {
            case .welcome: "Import a configuration for your own WireGuard server. Your configuration stays on your device. Only your chosen VPN server receives tunnel traffic. WGEX collects no data about you."
            case .explainVPN: "The first time you save a tunnel, iOS will ask to add a VPN configuration. This lets WGEX route traffic through your server. You confirm it with Face ID, Touch ID or your passcode, and you can manage it in system Settings. Nothing is saved before the next step, and you can skip adding a tunnel for now."
            case .bringTunnels: PlatformStrings.migrationBringBody
            case .turnOffWireGuard: PlatformStrings.migrationTurnOffBody
            case .killSwitch: PlatformStrings.migrationKillSwitchBody
            case .connect: PlatformStrings.connectBody
            }
        }

        // MARK: Migration

        @ViewBuilder private var rows: some View {
            switch step {
            case .welcome:
                card(Label("No accounts. No provided servers. No analytics.", systemImage: "hand.raised"))
            case .explainVPN:
                #if DEBUG
                    card(Label(model.backendMessage, systemImage: "info.circle"))
                #else
                    card(Label("Your tunnel uses the iOS VPN configuration.", systemImage: "info.circle"))
                #endif
            case .bringTunnels:
                IOSBringTunnelsRows(importedNames: imported.map(\.name), origin: origin) { source in
                    importSource = source
                    importing = true
                }
            case .turnOffWireGuard:
                IOSTurnOffRows(confirmation: $turnOff, hint: hint, wgexTunnelOn: model.profiles.contains { model.isTunnelOn($0.id) })
            case .killSwitch:
                IOSKillSwitchRows(isOn: killSwitchOn, setOn: { on in
                    if on { killSwitchWarning = true } else { killSwitchOn = false }
                })
            case .connect:
                IOSConnectNowRows(model: model, tunnels: imported)
            }
        }

        private var continueTitle: String {
            if step == .bringTunnels, !hasImported { return PlatformStrings.migrationSkip }
            let isLast = step.following(imported: hasImported, fromWireGuard: fromWireGuard) == nil
            return isLast ? PlatformStrings.migrationFinish : PlatformStrings.installNoticeContinue
        }

        private var canAdvance: Bool {
            switch step {
            // One question, about the tunnels just added; it decides which steps and which advice follow.
            case .bringTunnels: !hasImported || origin.wrappedValue != .unanswered
            case .turnOffWireGuard: IOSVPNHint.canContinue(turnOff, hint: hint.seemsOn)
            case .welcome, .explainVPN, .killSwitch, .connect: true
            }
        }

        /// A relaunch resumes the saved run once the stored state has been read.
        private func resumeIfNeeded() {
            guard !model.restorationPending, !resumed else { return }
            resumed = true
            if var progress = model.migration, progress.resumesOnLaunch {
                progress.resume()
                model.migration = progress
                // The closing step needs a tunnel; a run without one goes back to the import.
                step = progress.step == .connect && !hasImported ? .bringTunnels : progress.step
                killSwitchOn = progress.killSwitchChosen
            }
        }

        /// Moves to a step and saves where the run stands. The run starts being saved when it reaches the migration.
        private func go(to next: IOSOnboardingStep) {
            step = next
            guard next.rawValue >= IOSOnboardingStep.bringTunnels.rawValue else { return }
            var progress = model.migration ?? IOSMigrationProgress(existing: model.profiles.map(\.id))
            progress.moved(to: next)
            model.migration = progress
            Task { await model.savePreferences() }
        }

        private func finishLater() {
            model.migration?.finishLater()
            model.onboardingComplete = true
            Task { await model.savePreferences() }
        }

        private func stopMigration() {
            model.migration?.stop()
            model.onboardingComplete = true
            Task { await model.savePreferences() }
        }

        private func advance() {
            if let next = step.following(imported: hasImported, fromWireGuard: fromWireGuard) {
                if step == .killSwitch {
                    // Only the choice is kept here. Each tunnel's kill switch is saved after its first connection.
                    model.migration?.chooseKillSwitch(killSwitchOn, imported: imported.map(\.id))
                }
                go(to: next)
            } else {
                // A run that brought nothing in is no migration: its empty baseline would make every tunnel added later look
                // migrated, and the first tunnel would never be offered the kill switch or tested as a migrated one.
                if hasImported { model.migration?.complete() } else { model.migration = nil }
                model.onboardingComplete = true
                Task { await model.savePreferences() }
            }
        }
    }
#endif
