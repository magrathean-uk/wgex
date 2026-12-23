// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// The three migration steps of setup (docs/design/migration.md section 2.6). Every control is a native Button, Toggle or
    /// ProgressView with a system style; nothing here is custom-styled.
    package extension MacOnboardingView {
        // MARK: Bring your WireGuard tunnels

        @ViewBuilder func bringTunnelsStep(_ step: MacOnboardingStep) -> some View {
            let count = model.migration.importedCount
            let fromWireGuard = !model.migration.wireGuardAbsent
            if fromWireGuard {
                message(step)
                note(MigrationCopy.bringExportHint)
                openWireGuardButton
            } else {
                note(MigrationCopy.bringMessagePlain)
            }
            Group {
                if count > 0 {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(MigrationCopy.imported(count))
                        note(MigrationNames.list(model.migration.importedNames))
                        if fromWireGuard { note(MigrationCopy.onDemandNotInExport) }
                    }
                } else {
                    note(MigrationCopy.nothingImportedYet)
                }
            }
            .accessibilityElement(children: .combine)
            .wgexAX(.onboarding, "importedSummary", label: count > 0 ? MigrationCopy.imported(count) : MigrationCopy.nothingImportedYet)
            reconciliationNotes
            footer {
                if count == 0 {
                    Button(MigrationCopy.skip) { model.skipBringingTunnels() }
                        .wgexControl(.onboarding, "skipImport", label: MigrationCopy.skip)
                        .buttonStyle(.bordered).disabled(model.busy)
                    Button(MigrationCopy.chooseFiles, action: chooseTunnelFiles)
                        .wgexControl(.onboarding, "chooseFiles", label: MigrationCopy.chooseFiles)
                        .buttonStyle(.borderedProminent).prominentTint().keyboardShortcut(.defaultAction)
                } else {
                    Button(MigrationCopy.chooseMoreFiles, action: chooseTunnelFiles)
                        .wgexControl(.onboarding, "chooseFiles", label: MigrationCopy.chooseMoreFiles)
                        .buttonStyle(.bordered)
                    nativeContinue
                }
            }
            leaveRow
        }

        /// Every tunnel the official app lists, by name and state; once something is imported, "N found in WireGuard, M imported"
        /// and the names left. Names only: WGEX cannot read another app's tunnel settings.
        @ViewBuilder private var reconciliationNotes: some View {
            if let reconciliation = model.migration.reconciliation {
                let imported = model.migration.importedCount > 0
                VStack(alignment: .leading, spacing: 2) {
                    if imported { Text(reconciliation.summary) }
                    note(reconciliation.listing)
                    if imported, let missing = reconciliation.notImportedLine {
                        note(missing)
                        note(MigrationCopy.notImportedHint)
                    }
                }
                .accessibilityElement(children: .combine)
                .wgexAX(.onboarding, "reconciliation", label: reconciliation.summary)
            }
        }

        // MARK: Turn off WireGuard

        @ViewBuilder func turnOffWireGuardStep(_ step: MacOnboardingStep) -> some View {
            @Bindable var migration = model.migration
            let onDemand = model.preferences.migration.setupOnDemandNames
            message(step)
            if !onDemand.isEmpty { note(MigrationCopy.onDemandSeen(onDemand)) }
            openWireGuardButton
            VStack(alignment: .leading, spacing: 8) {
                switch migration.turnOffState {
                case .notChecked, .checking:
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        note(MigrationCopy.checking)
                    }
                case let .tunnelActive(names): note(MigrationCopy.tunnelActive(MigrationNames.list(names)))
                case let .onDemandArmed(names): note(MigrationCopy.onDemandArmed(MigrationNames.list(names)))
                case .unverified:
                    note(MigrationCopy.unverified)
                    Toggle(MigrationCopy.confirmOff, isOn: $migration.confirmedOff)
                        .wgexControl(.onboarding, "confirmOff", label: MigrationCopy.confirmOff)
                case .clear: note(MigrationCopy.clear)
                }
            }
            .accessibilityElement(children: .contain)
            .wgexAX(.onboarding, "wireGuardState", label: MigrationCopy.turnOffTitle)
            footer {
                Button(MigrationCopy.back) { model.goBackFromTurnOff() }
                    .wgexControl(.onboarding, "turnOffBack", label: MigrationCopy.back)
                    .buttonStyle(.bordered).disabled(model.busy)
                Button(MigrationCopy.checkAgain) { Task { await model.enteredOnboardingStep(.turnOffWireGuard) } }
                    .wgexControl(.onboarding, "checkAgain", label: MigrationCopy.checkAgain)
                    .buttonStyle(.bordered).disabled(migration.turnOffState == .checking)
                if !migration.canContinueFromTurnOff {
                    Button(MigrationCopy.continueAnyway) { model.askToContinueAnyway() }
                        .wgexControl(.onboarding, "continueAnyway", label: MigrationCopy.continueAnyway)
                        .buttonStyle(.bordered).disabled(migration.turnOffState == .checking || model.busy)
                }
                nativeContinue
            }
            leaveRow
                .confirmationDialog(
                    MigrationCopy.continueAnywayTitle, isPresented: $migration.confirmingContinueAnyway, titleVisibility: .visible,
                ) {
                    Button(MigrationCopy.continueAnywayConfirm, role: .destructive) { model.confirmContinueAnyway() }
                    Button(MacStrings.cancel, role: .cancel) { migration.confirmingContinueAnyway = false }
                } message: {
                    Text(MigrationCopy.continueAnywayWarning)
                }
        }

        // MARK: Kill switch

        @ViewBuilder func killSwitchStep(_ step: MacOnboardingStep) -> some View {
            message(step)
            VStack(alignment: .leading, spacing: 6) {
                Toggle(MigrationCopy.killSwitchToggle, isOn: Binding(
                    get: { model.migration.killSwitchChoice }, set: { model.setKillSwitchChoice($0) },
                ))
                .wgexControl(.onboarding, "killSwitch", label: MigrationCopy.killSwitchToggle)
                if let warning = ProtectionWarnings.killSwitchTurnedOn(platform: .mac) {
                    note(warning)
                }
                note(MigrationCopy.killSwitchTiming)
                note(MigrationCopy.connectNext)
            }
            footer {
                Button(MacStrings.done) {
                    model.finishMigrationSetup()
                    finished()
                }
                .wgexControl(.onboarding, "finish", label: MacStrings.done)
                .buttonStyle(.borderedProminent).prominentTint().keyboardShortcut(.defaultAction)
            }
            leaveRow
        }

        // MARK: Parts

        /// The two ways out, on every migration step: "Stop Migration" ends the run and keeps what was imported; "Finish Later"
        /// (also Esc) closes setup and leaves the run resumable.
        private var leaveRow: some View {
            HStack(spacing: 12) {
                Button(MigrationCopy.stopMigration) {
                    model.stopMigration()
                    finished()
                }
                .wgexControl(.onboarding, "stopMigration", label: MigrationCopy.stopMigration)
                Spacer(minLength: 12)
                Button(MigrationCopy.finishLater) { model.finishSetupLater() }
                    .wgexControl(.onboarding, "finishLater", label: MigrationCopy.finishLater)
                    .keyboardShortcut(.cancelAction)
            }
            .buttonStyle(.borderless).controlSize(.small)
            .disabled(model.busy)
        }

        /// Opens the official app, where the export and the switching off happen. Opening it is all this does.
        @ViewBuilder private var openWireGuardButton: some View {
            if model.migration.wireGuardInstalled() {
                Button(MigrationCopy.openWireGuard) { model.migration.openWireGuard() }
                    .wgexControl(.onboarding, "openWireGuard", label: MigrationCopy.openWireGuard)
                    .buttonStyle(.bordered).controlSize(.small)
            }
        }

        private func note(_ text: String) -> some View {
            Text(text).font(MacDesign.small).foregroundStyle(MacDesign.label2).fixedSize(horizontal: false, vertical: true)
        }

        /// Continue with the system's prominent style: the migration steps use no custom button style.
        private var nativeContinue: some View {
            Button(MacStrings.continueLabel) { Task { await model.advanceOnboarding() } }
                .wgexControl(.onboarding, "continue", label: MacStrings.continueLabel)
                .buttonStyle(.borderedProminent).prominentTint().keyboardShortcut(model.canAdvance ? .defaultAction : nil)
                .disabled(!model.canAdvance || model.busy)
                .lineLimit(1).fixedSize()
        }
    }
#endif
