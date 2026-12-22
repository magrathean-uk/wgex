// SPDX-License-Identifier: MIT

#if os(iOS)
    import SwiftUI
    import WGEXCore

    public struct IOSOnboardingScreen<Model: IOSAppState>: View {
        private let model: Model
        @State private var step: IOSOnboardingStep
        @State private var importing = false
        @State private var warning = false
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

        public var body: some View {
            if model.storageUnavailable {
                IOSStorageUnavailableView()
            } else if model.storeLocked {
                IOSLockedView()
            } else if model.restorationPending {
                IOSRestoringView()
            } else {
                content
            }
        }

        private var imported: [TunnelProfile] {
            guard let progress = model.migration else { return [] }
            let ids = Set(progress.imported(in: model.profiles.map(\.id)))
            return model.profiles.filter { ids.contains($0.id) }
        }

        private var hasImported: Bool { !imported.isEmpty }

        private var content: some View {
            NavigationStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: IOSDesign.Space.detail) {
                        stepIndicator
                        if step.showsMark {
                            mark
                        }
                        Text(title).font(.system(size: IOSDesign.TypeSize.welcome, weight: .bold))
                            .foregroundStyle(IOSDesign.text)
                            .accessibilityAddTraits(.isHeader)
                        Text(message).font(IOSDesign.body).foregroundStyle(IOSDesign.textSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                        if step.isMigrationStep {
                            migrationRows
                        } else {
                            IOSCardRows { accessory }
                                .font(IOSDesign.body).foregroundStyle(IOSDesign.text)
                                .labeledContentStyle(IOSRowLabeledContentStyle())
                        }
                        actions
                        if step.isMigrationStep {
                            IOSMigrationExits(finishLater: finishLater, stop: stopMigration)
                        }
                    }
                    .padding(IOSDesign.Space.page)
                    .frame(maxWidth: 470, alignment: .leading)
                    .frame(maxWidth: .infinity)
                }
                .background(IOSDesign.pageBackground)
                .tint(IOSDesign.accent)
                .navigationTitle("Welcome to WGEX")
                .sheet(isPresented: $importing, onDismiss: {
                    if model.editor == nil {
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
                .sheet(isPresented: $killSwitchWarning) {
                    WarningSheet(content: .forceAllTraffic, onConfirm: {
                        killSwitchOn = true; killSwitchWarning = false
                    }, onCancel: { killSwitchWarning = false })
                }
                .sheet(isPresented: $warning) {
                    WarningSheet(content: .forceAllTraffic, onConfirm: {
                        model.protection.ios.includeAllNetworks = true; warning = false
                    }, onCancel: { warning = false })
                }
            }
            .interactiveDismissDisabled()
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
                ForEach(IOSOnboardingStep.sequence(imported: hasImported), id: \.self) { item in
                    RoundedRectangle(cornerRadius: 2).fill(item == step ? IOSDesign.accent : IOSDesign.hairline)
                        .frame(width: item == step ? 24 : 8, height: 8)
                }
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(stepLabel)
        }

        private var stepLabel: String {
            let count = IOSOnboardingStep.sequence(imported: hasImported).count
            return OnboardingCopy.stepLabel(index: step.position(imported: hasImported), count: count)
        }

        private var actions: some View {
            VStack(spacing: IOSDesign.Space.medium) {
                Button(continueTitle, action: advance)
                    .buttonStyle(.borderedProminent)
                    .disabled(!canAdvance)
                if let previous = step.preceding(imported: hasImported) {
                    Button("Back") { go(to: previous) }.buttonStyle(.bordered)
                }
            }.frame(maxWidth: .infinity)
        }

        @ViewBuilder private var accessory: some View {
            switch step {
            case .bringTunnels, .turnOffWireGuard, .killSwitch:
                EmptyView()
            case .explainVPN:
                #if DEBUG
                    Label(model.backendMessage, systemImage: "info.circle")
                #else
                    Label("Your tunnel uses the iOS VPN configuration.", systemImage: "info.circle")
                #endif
            case .onDemand:
                Label("Set on-demand rules with Edit on the tunnel's page.", systemImage: "antenna.radiowaves.left.and.right")
            case .forceAllTraffic:
                LabeledContent("Force all traffic", value: model.protection.effectiveIOS.includeAllNetworks ? "On" : "Off")
                Button("Read the warning") { warning = true }.buttonStyle(.bordered)
            case .welcome:
                Label("No accounts. No provided servers. No analytics.", systemImage: "hand.raised")
            }
        }

        private var title: String {
            switch step {
            case .welcome: "Your connection. Your server."
            case .explainVPN: "Allow a VPN connection"
            case .bringTunnels: PlatformStrings.migrationBringTitle
            case .turnOffWireGuard: PlatformStrings.migrationTurnOffTitle
            case .killSwitch: PlatformStrings.migrationKillSwitchTitle
            case .onDemand: "Connect on demand"
            case .forceAllTraffic: "Force all traffic is optional"
            }
        }

        private var message: String {
            switch step {
            case .welcome: "Import a configuration for your own WireGuard server. Your configuration stays on your device. Only your chosen VPN server receives tunnel traffic. WGEX does not collect analytics."
            case .explainVPN: "The first time you save a tunnel, iOS will ask to add a VPN configuration. This lets WGEX route traffic through your server. You confirm it with Face ID, Touch ID or your passcode, and you can manage it in system Settings. Nothing is saved before the next step, and you can skip adding a tunnel for now."
            case .bringTunnels: PlatformStrings.migrationBringBody
            case .turnOffWireGuard: PlatformStrings.migrationTurnOffBody
            case .killSwitch: PlatformStrings.migrationKillSwitchBody
            case .onDemand: "Each tunnel can connect on its own on cellular, on Wi-Fi, or on chosen Wi-Fi networks. Set this in the tunnel's editor. A hostile network can imitate a listed Wi-Fi name."
            case .forceAllTraffic: "Force all traffic starts off. It changes routing for system services and can interrupt connectivity during updates, CarPlay, Personal Hotspot and local DNS. Read the warning before enabling it."
            }
        }

        // MARK: Migration

        @ViewBuilder private var migrationRows: some View {
            switch step {
            case .bringTunnels:
                IOSBringTunnelsRows(importedNames: imported.map(\.name)) { source in
                    importSource = source
                    importing = true
                }
            case .turnOffWireGuard:
                IOSTurnOffRows(confirmation: $turnOff, hint: hint)
            default:
                IOSKillSwitchRows(isOn: killSwitchOn, setOn: { on in
                    if on { killSwitchWarning = true } else { killSwitchOn = false }
                })
            }
        }

        private var continueTitle: String {
            if step == .bringTunnels, !hasImported { return PlatformStrings.migrationSkip }
            return step.following(imported: hasImported) == nil ? PlatformStrings.migrationFinish : PlatformStrings.installNoticeContinue
        }

        private var canAdvance: Bool {
            step != .turnOffWireGuard || IOSVPNHint.canContinue(turnOff, hint: hint.seemsOn)
        }

        /// A relaunch resumes the saved run once the stored state has been read.
        private func resumeIfNeeded() {
            guard !model.restorationPending, !resumed else { return }
            resumed = true
            if var progress = model.migration, progress.resumesOnLaunch {
                progress.resume()
                model.migration = progress
                step = progress.step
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
            if let next = step.following(imported: hasImported) {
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
