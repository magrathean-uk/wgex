// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// Notices the migration leaves in the main window: WireGuard coming back while a WGEX tunnel is wanted, a failed first
    /// connection, blocking that could not be turned on, and the one-time suggestion to remove the old setup. Native
    /// controls only; nothing shows when there is nothing to say.
    package struct MacMigrationNotices: View {
        package let model: MacShellModel

        /// Whether any notice shows. The inset above the page exists only then: an empty row costs no space.
        package var showsAny: Bool {
            model.migration.returnWarning != nil || model.migration.selfTestFailure != nil || model.killSwitchNotApplied
                || model.preferences.migration.suggestionPending || showsFinishSetup
        }

        /// A migration that was left unfinished, with setup not on screen.
        package var showsFinishSetup: Bool {
            model.migrationSetupUnfinished && !model.showsOnboarding
        }

        package var body: some View {
            let migration = model.migration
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
                if let failure = migration.selfTestFailure {
                    notice(failure) { migration.selfTestFailure = nil }
                }
                if model.killSwitchNotApplied {
                    notice(MigrationCopy.killSwitchNotApplied) { model.dismissKillSwitchNotApplied() }
                }
                if model.preferences.migration.suggestionPending {
                    notice(MigrationCopy.removeOldSetup) { model.dismissOldSetupSuggestion() }
                }
            }
            .padding(.top, showsAny ? 8 : 0)
        }

        private func notice(_ text: String, check: Bool = false, dismiss: @escaping () -> Void) -> some View {
            GroupBox {
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(text).fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 12)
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
