// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// Background Service (SPEC 8.3): three facts, then one next step for the current state (a lead action and quieter
    /// alternatives, #41), then Uninstall on its own at the foot. The uninstall flow itself is the existing sheet.
    package struct MacBackgroundServicePage: View {
        @Bindable private var model: MacShellModel
        private let simulateApproval: () -> Void
        @State private var presentsUninstall = false

        package init(model: MacShellModel, simulateApproval: @escaping () -> Void = {}) {
            self.model = model
            self.simulateApproval = simulateApproval
        }

        package var body: some View {
            let facts = MacAppPagesPresentation.serviceFacts(
                state: model.serviceState, running: model.daemonRunning, install: model.secureInstall,
            )
            let nextStep = MacAppPagesPresentation.nextStep(
                state: model.serviceState, running: model.daemonRunning, install: model.secureInstall,
                updateAvailable: model.updateAvailable,
                needsRegistration: model.serviceState == .notRegistered || model.serviceState == .notFound,
            )
            Form {
                Section {
                    ForEach(facts) { fact in factRow(fact) }
                }
                Section {
                    MacServiceNextStepView(
                        step: nextStep,
                        simulateApproval: model.simulated && model.serviceState == .requiresApproval ? simulateApproval : nil,
                        isBusy: model.busy, isGuarded: model.hostGuarded, primaryIsDefault: false, inSetup: false, perform: perform,
                    )
                }
                if model.downgradeDetected {
                    Section {
                        LabeledContent {
                            Text(MacStrings.downgradeDetected).lineLimit(1).fixedSize()
                        } label: {
                            Text(MacStrings.downgradeState).lineLimit(1)
                            Text(UserStrings.downgradeDetected)
                        }
                        .accessibilityIdentifier("wgex.settings.downgradeState") // M04-T20: keep the native label
                    }
                }
                if model.appTooOld {
                    Section {
                        LabeledContent {
                            Text(MacStrings.appTooOldTitle).lineLimit(1).fixedSize()
                        } label: {
                            Text(MacStrings.appVersionState).lineLimit(1)
                            Text(MacStrings.appTooOldAction)
                        }
                        .accessibilityIdentifier("wgex.settings.appTooOldState")
                    }
                }
                uninstallSection
            }
            .formStyle(.macCards(title: MacSettingsTab.service.title))
            .sheet(isPresented: $presentsUninstall) { MacUninstallSheet(uninstall: model.uninstall) }
        }

        /// Uninstall on its own at the foot, as Delete sits in System Settings (SPEC 8.3, D11).
        private var uninstallSection: some View {
            Section {
                Button(role: .destructive) { presentsUninstall = true } label: {
                    Text(MacStrings.uninstallWGEXEllipsis).lineLimit(1)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .contentShape(.rect)
                }
                .buttonStyle(.macDestructive)
                .wgexControl(.service, "uninstallOpen", label: MacStrings.uninstallWGEXEllipsis)
                .disabled(model.hostGuarded)
            } header: {
                Text(MacStrings.uninstallGroup)
            } footer: {
                Text(MacStrings.uninstallFootnote).font(MacDesign.caption).foregroundStyle(MacDesign.label2)
            }
        }

        private func factRow(_ fact: MacAppPagesPresentation.Fact) -> some View {
            LabeledContent {
                HStack(spacing: 12) {
                    Text(fact.value).foregroundStyle(MacDesign.textSecondary).monospacedDigit().lineLimit(1).truncationMode(.middle)
                        .wgexAX(.service, "fact", label: fact.label, item: fact.id)
                        .accessibilityValue(fact.value)
                }
            } label: {
                Text(fact.label).lineLimit(1).layoutPriority(1)
                if let detail = fact.detail {
                    Text(detail)
                }
            }
        }

        private func perform(_ action: MacAppPagesPresentation.ServiceAction) {
            switch action {
            case .registerAgain: registerAgain()
            case .openSettings: model.openApproval()
            case .verifyInstall: Task { await model.verifySecureInstall() }
            case .finishUpdate: Task { await model.finishUpdate() }
            }
        }

        private func registerAgain() {
            Task {
                switch MacAppPagesPresentation.registerAgain(for: model.serviceState) {
                case .register: await model.registerService()
                case .reregister: await model.reregisterService()
                }
            }
        }
    }

    /// The explanation, lead action and alternatives for one `NextStep`. The paragraph wraps at any width; the lead action
    /// sits under it at full prominence; alternatives are quiet and wrap onto further lines instead of squeezing it.
    package struct MacServiceNextStepView: View {
        internal let step: MacAppPagesPresentation.NextStep
        internal let simulateApproval: (() -> Void)?
        internal let isBusy: Bool
        internal let isGuarded: Bool
        /// Return presses the lead action (setup hands Return to Continue once it is enabled).
        internal let primaryIsDefault: Bool
        /// Setup keeps its own identifiers for the two controls it shares with the page.
        internal let inSetup: Bool
        internal let perform: (MacAppPagesPresentation.ServiceAction) -> Void

        package var body: some View {
            VStack(alignment: .leading, spacing: 10) {
                Text(step.message)
                    .foregroundStyle(MacDesign.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let primary = step.primary {
                    button(primary, prominent: true)
                }
                let quiet = step.alternatives
                if !quiet.isEmpty || simulateApproval != nil {
                    // Wrap: the row never forces a width on the lead action or the paragraph above it.
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 8) { alternativeButtons(quiet) }
                        VStack(alignment: .leading, spacing: 8) { alternativeButtons(quiet) }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }

        @ViewBuilder private func alternativeButtons(_ quiet: [MacAppPagesPresentation.ServiceAction]) -> some View {
            ForEach(Array(quiet.enumerated()), id: \.offset) { _, action in button(action, prominent: false) }
            if let simulateApproval {
                Button(MacStrings.simulateApproval, action: simulateApproval)
                    .buttonStyle(.macSecondary)
                    .wgexControl(.onboarding, "simulateApproval", label: MacStrings.simulateApproval)
                    .lineLimit(1)
            }
        }

        @ViewBuilder private func button(_ action: MacAppPagesPresentation.ServiceAction, prominent: Bool) -> some View {
            let allowed = action == .openSettings ? !isGuarded : !isGuarded && !isBusy
            if prominent {
                Button(title(action)) { perform(action) }
                    .buttonStyle(.macPrimary)
                    .keyboardShortcut(primaryIsDefault ? .defaultAction : nil)
                    .modifier(Identified(action: action, inSetup: inSetup))
                    .disabled(!allowed)
                    .lineLimit(1)
            } else {
                Button(title(action)) { perform(action) }
                    .buttonStyle(.macSecondary)
                    .modifier(Identified(action: action, inSetup: inSetup))
                    .disabled(!allowed)
                    .lineLimit(1)
            }
        }

        private func title(_ action: MacAppPagesPresentation.ServiceAction) -> String {
            switch action {
            case .registerAgain: MacStrings.registerAgain
            case .openSettings: inSetup ? MacStrings.openSystemSettingsEllipsis : MacStrings.openLoginItemsSettings
            case let .verifyInstall(title): title
            case .finishUpdate: MacStrings.finishUpdateEllipsis
            }
        }

        /// One literal identifier per control, so the accessibility catalogue stays checkable.
        private struct Identified: ViewModifier {
            let action: MacAppPagesPresentation.ServiceAction
            let inSetup: Bool

            func body(content: Content) -> some View {
                switch action {
                case .registerAgain where inSetup:
                    content.wgexControl(.onboarding, "registerBackgroundService", label: MacStrings.registerAgain)
                case .registerAgain:
                    content.wgexControl(.settings, "reRegisterBackgroundService", label: MacStrings.registerAgain)
                case .openSettings where inSetup:
                    content.wgexControl(.onboarding, "openSystemSettings", label: MacStrings.openSystemSettingsEllipsis)
                case .openSettings:
                    content.wgexControl(.service, "openSystemSettings", label: MacStrings.openLoginItemsSettings)
                case let .verifyInstall(title):
                    content.wgexControl(.service, "actionTitle", label: title)
                case .finishUpdate:
                    content.wgexControl(.service, "finishUpdate", label: MacStrings.finishUpdateEllipsis)
                }
            }
        }
    }
#endif
