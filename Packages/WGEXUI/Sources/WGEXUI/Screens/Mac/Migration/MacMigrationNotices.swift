// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// Notices the migration leaves in the main window: WireGuard coming back while a WGEX tunnel is wanted, a failed first
    /// connection, blocking that could not be turned on, tunnels that connected by themselves in WireGuard, and the one-time
    /// suggestion to remove the old setup. Native
    /// controls only; nothing shows when there is nothing to say.
    package struct MacMigrationNotices: View {
        package let model: MacShellModel

        /// Whether any notice shows. The inset above the page exists only then: an empty row costs no space.
        package var showsAny: Bool {
            showsOtherThanReminder || !model.onDemandReminders.isEmpty
        }

        private var showsOtherThanReminder: Bool {
            model.migration.returnWarning != nil || model.migration.selfTestFailure != nil || model.migration.firstConnect != nil
                || model.killSwitchNotApplied
                || model.migration.killSwitchOfferID != nil
                || model.showsOldSetupSuggestion || showsFinishSetup
        }

        /// A migration that was left unfinished, with setup not on screen.
        package var showsFinishSetup: Bool {
            model.migrationSetupUnfinished && !model.showsOnboarding
        }

        package var body: some View {
            let migration = model.migration
            // Resolved once: each read compares every remembered name with every tunnel.
            let reminders = model.onDemandReminders
            VStack(spacing: 8) {
                if showsFinishSetup {
                    GroupBox {
                        HStack(alignment: .firstTextBaseline, spacing: 12) {
                            Text(MigrationCopy.finishSetupNotice).fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 12)
                            Button(MigrationCopy.finishSetupAction) { model.routeWindow(.setup) }
                                .wgexControl(.main, "finishSetup", label: MigrationCopy.finishSetupAction)
                        }
                    }
                    .accessibilityElement(children: .contain)
                    .wgexAX(.main, "migrationNotice", label: MigrationCopy.finishSetupNotice)
                }
                if let warning = migration.returnWarning {
                    notice(warning.message, check: true) { migration.dismissReturnWarning() }
                }
                if migration.killSwitchOfferID != nil { killSwitchOffer }
                if let rows = model.firstConnectRows, let run = migration.firstConnect { firstConnectTest(rows, run) }
                if let failure = migration.selfTestFailure {
                    notice(failure, opensWireGuard: migration.wireGuardInstalled()) { migration.selfTestFailure = nil }
                }
                if model.killSwitchNotApplied {
                    notice(MigrationCopy.killSwitchNotApplied) { model.dismissKillSwitchNotApplied() }
                }
                if !reminders.isEmpty { onDemandReminder(reminders) }
                if model.showsOldSetupSuggestion {
                    notice(MigrationCopy.removeOldSetup(keep: model.tunnelsToKeepInWireGuard), check: true) {
                        model.dismissOldSetupSuggestion()
                    }
                }
            }
            .padding(.top, !reminders.isEmpty || showsOtherThanReminder ? 8 : 0)
        }

        /// The tunnels to set on-demand activation up for again, with a way to the page of each one (the first three).
        private func onDemandReminder(_ reminders: [MacShellModel.OnDemandReminder]) -> some View {
            let text = MigrationCopy.onDemandReminder(reminders.map(\.name))
            return GroupBox {
                VStack(alignment: .leading, spacing: 6) {
                    Text(text).fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 8) {
                        ForEach(reminders.filter { $0.profileID != nil }.prefix(3), id: \.name) { reminder in
                            if let id = reminder.profileID {
                                let title = MigrationCopy.openTunnel(reminder.name)
                                Button(title) { model.windowSelection = .tunnel(id) }
                                    .wgexControl(.main, "openOnDemandTunnel", label: title, item: id.uuidString)
                                    .lineLimit(1)
                            }
                        }
                        Spacer(minLength: 12)
                        Button(MigrationCopy.dismiss) { model.dismissOnDemandReminder() }
                            .wgexControl(.main, "migrationDismiss", label: MigrationCopy.dismiss)
                    }
                }
            }
            .accessibilityElement(children: .contain)
            .wgexAX(.main, "migrationNotice", label: text)
        }

        /// The test while it runs: its steps as they stand, and Cancel Test. The verdict comes as the notice below when it ends.
        private func firstConnectTest(_ rows: [FirstConnectProgress.Row], _ run: FirstConnectProgress) -> some View {
            GroupBox {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text(MigrationCopy.testingTitle).font(.headline)
                    }
                    Text(MigrationCopy.testingMessage).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                    ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                        LabeledContent(row.title, value: row.state.text).font(MacDesign.small)
                    }
                    HStack {
                        Spacer()
                        Button(run.cancelTitle) { Task { await model.cancelFirstConnectTest() } }
                            .wgexControl(.main, "cancelTest", label: MigrationCopy.testCancel)
                            .disabled(run.cancelling)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .contain)
            .wgexAX(.main, "firstConnectTest", label: MigrationCopy.testingTitle)
        }

        /// The one switch, off by default, with the same warning as setup. Done keeps whatever the switch shows.
        private var killSwitchOffer: some View {
            @Bindable var migration = model.migration
            return GroupBox {
                VStack(alignment: .leading, spacing: 6) {
                    Text(MigrationCopy.killSwitchOfferTitle).font(.headline)
                    Text(MigrationCopy.killSwitchOfferMessage)
                    Toggle(MigrationCopy.killSwitchToggle, isOn: $migration.killSwitchOfferChoice)
                        .wgexControl(.main, "killSwitchOffer", label: MigrationCopy.killSwitchToggle)
                    if let warning = ProtectionWarnings.killSwitchTurnedOn(platform: .mac) {
                        Text(warning).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                    }
                    Text(MigrationCopy.killSwitchTiming).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                    HStack {
                        Spacer()
                        Button(MigrationCopy.killSwitchOfferDone) { model.finishKillSwitchOffer() }
                            .wgexControl(.main, "killSwitchOfferDone", label: MigrationCopy.killSwitchOfferDone)
                            .buttonStyle(.borderedProminent).prominentTint().keyboardShortcut(.defaultAction)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .contain)
            .wgexAX(.main, "migrationNotice", label: MigrationCopy.killSwitchOfferTitle)
        }

        private func notice(
            _ text: String, check: Bool = false, opensWireGuard: Bool = false, dismiss: @escaping () -> Void,
        ) -> some View {
            GroupBox {
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(text).fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 12)
                    if opensWireGuard {
                        Button(MigrationCopy.openWireGuard) { model.migration.openWireGuard() }
                            .wgexControl(.main, "openWireGuard", label: MigrationCopy.openWireGuard)
                    }
                    if check {
                        Button(MigrationCopy.checkAgain) { Task { await model.migration.refreshWatch() } }
                            .wgexControl(.main, "migrationCheckAgain", label: MigrationCopy.checkAgain)
                    }
                    Button(MigrationCopy.dismiss, action: dismiss)
                        .wgexControl(.main, "migrationDismiss", label: MigrationCopy.dismiss)
                }
            }
            .accessibilityElement(children: .contain)
            .wgexAX(.main, "migrationNotice", label: text)
        }
    }
#endif
