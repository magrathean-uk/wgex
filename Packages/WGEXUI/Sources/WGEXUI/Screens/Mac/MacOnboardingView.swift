// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// First-run setup (SPEC 7): sheets on the main window with progress dots. Welcome; Allow WGEX in the Background, whose
    /// Continue waits for macOS to report the service running and for the app to be secured; then the guided migration off the
    /// official WireGuard app (bring tunnels, turn WireGuard off, one kill-switch choice, in
    /// `MacOnboardingView+Migration.swift`); a skipped import ends on Add a Tunnel, the SPEC 6.1 content with "Not Now".
    /// Start-up lives on its own page.
    public struct MacOnboardingView: View {
        @Bindable package var model: MacShellModel
        package let finished: () -> Void
        private let addProfile: () -> Void
        private let paste: () -> Void
        private let createEmpty: () -> Void
        private let dropProfiles: ([URL]) -> Bool
        private let simulateApproval: () -> Void
        package let chooseTunnelFiles: () -> Void
        package let importTunnelFiles: ([URL]) -> Bool

        /// `finished` is "Not Now"; the step 3 rows and a dropped file leave setup and run the window's own Add actions.
        public init(
            model: MacShellModel,
            finished: @escaping () -> Void = {},
            addProfile: @escaping () -> Void = {},
            paste: @escaping () -> Void = {},
            createEmpty: @escaping () -> Void = {},
            dropProfiles: @escaping ([URL]) -> Bool = { _ in false },
            simulateApproval: @escaping () -> Void = {},
            chooseTunnelFiles: @escaping () -> Void = {},
            importTunnelFiles: @escaping ([URL]) -> Bool = { _ in false },
        ) {
            self.chooseTunnelFiles = chooseTunnelFiles; self.importTunnelFiles = importTunnelFiles
            self.paste = paste; self.createEmpty = createEmpty; self.dropProfiles = dropProfiles
            self.model = model; self.finished = finished; self.addProfile = addProfile; self.simulateApproval = simulateApproval
        }

        public var body: some View {
            let step = model.onboardingStep
            VStack(alignment: .leading, spacing: 14) {
                Text(step.title).font(MacDesign.heading).lineLimit(1)
                // One builder per step; the migration steps are in `MacOnboardingView+Migration.swift`.
                switch step {
                case .welcome: welcomeStep(step)
                case .backgroundService: serviceStep(step)
                case .bringTunnels: bringTunnelsStep(step)
                case .turnOffWireGuard: turnOffWireGuardStep(step)
                case .killSwitch: killSwitchStep(step)
                case .addTunnel: addTunnelStep()
                }
                // Feedback sits in the flow above the footer, never over the buttons.
                if step != .addTunnel, let message = model.operationMessage {
                    MacToast(message, dismiss: model.dismissMessage)
                }
            }
            .buttonStyle(.macSecondary)
            .padding(20).frame(minWidth: 440, idealWidth: 520, maxWidth: 700, alignment: .leading)
            .background(MacDesign.pageBackground)
            .dropDestination(for: URL.self) { urls, _ in
                guard !urls.isEmpty else { return false }
                switch model.onboardingStep {
                case .addTunnel: return dropProfiles(urls)
                case .bringTunnels: return importTunnelFiles(urls)
                case .welcome, .backgroundService, .turnOffWireGuard, .killSwitch: return false
                }
            }
            .task(id: step) { await model.enteredOnboardingStep(step) }
            // The window's close button takes the sheet with it while the flag is still set: that is "Finish Later" too.
            .onDisappear { if model.migrationRunActive, model.showsOnboarding { model.finishSetupLater() } }
            .accessibilityElement(children: .contain)
            .wgexAX(.onboarding, "surface", label: step.title)
        }

        @ViewBuilder private func welcomeStep(_ step: MacOnboardingStep) -> some View {
            message(step)
            footer {
                notNowButton
                continueButton
            }
        }

        /// Next step for the service, then the footer: Continue is the default once the service runs and the app is secured,
        /// and until then the step's own lead action is (Open System Settings…, Register Again, Secure install, Finish Update…).
        @ViewBuilder private func serviceStep(_ step: MacOnboardingStep) -> some View {
            message(step)
            serviceGroup
            footer {
                notNowButton
                continueButton
            }
        }

        private func addTunnelStep() -> some View {
            // The Add a Tunnel content shows its own text; its "Not Now" row shares a line with the dots, and its feedback
            // stays inline below that row.
            VStack(alignment: .leading, spacing: 10) {
                MacAddTunnelView(
                    chooseFile: addProfile, paste: paste, createEmpty: createEmpty,
                    dismissTitle: MacStrings.notNow, dismiss: finished, showsHeading: false,
                )
                .overlay(alignment: Alignment(horizontal: .leading, vertical: .lastTextBaseline)) {
                    progressDots.alignmentGuide(.lastTextBaseline) { $0[VerticalAlignment.center] + 4 }
                }
                if let message = model.operationMessage {
                    MacToast(message, dismiss: model.dismissMessage)
                }
            }
        }

        package func message(_ step: MacOnboardingStep) -> some View {
            Text(step.message).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                .fixedSize(horizontal: false, vertical: true)
        }

        package func footer(@ViewBuilder _ buttons: () -> some View) -> some View {
            HStack(spacing: 8) {
                progressDots
                Spacer(minLength: 12)
                buttons()
            }
            .padding(.top, 6)
        }

        /// Display only: the filled dot is the current step.
        package var progressDots: some View {
            let path = model.onboardingPath
            return HStack(spacing: 6) {
                ForEach(path) { step in
                    Circle().fill(step == model.onboardingStep ? MacDesign.label : MacDesign.label3).frame(width: 7, height: 7)
                }
            }
            .accessibilityElement(children: .ignore)
            .wgexAX(.onboarding, "step", label: model.onboardingStep.progressLabel(in: path))
        }

        /// The way out of the first two steps, also with Esc. Setup counts as done, so it does not open again by itself; the
        /// notice in the main window goes on saying what the background service still needs.
        private var notNowButton: some View {
            Button(MacStrings.notNow) {
                Task { await model.completeOnboarding() }
                finished()
            }
            .wgexControl(.onboarding, "notNow", label: MacStrings.notNow)
            .keyboardShortcut(.cancelAction)
            .lineLimit(1).fixedSize()
        }

        private var continueButton: some View {
            Button(MacStrings.continueLabel) { Task { await model.advanceOnboarding() } }
                .wgexControl(.onboarding, "continue", label: MacStrings.continueLabel)
                .buttonStyle(.macPrimary).keyboardShortcut(model.canAdvance ? .defaultAction : nil)
                .disabled(!model.canAdvance || model.busy)
                .lineLimit(1).fixedSize()
        }

        /// One grouped row, "Background service", with its state in words, then the one next step for that state.
        private var serviceGroup: some View {
            let word = MacOnboardingStep.serviceWord(state: model.serviceState, running: model.daemonRunning)
            let next = MacAppPagesPresentation.setupStep(MacAppPagesPresentation.nextStep(
                state: model.serviceState, running: model.daemonRunning, install: model.setupInstall,
                updateAvailable: model.updateAvailable, needsRegistration: model.setupOffersRegisterAgain,
            ), install: model.setupInstall)
            return VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text(MacStrings.backgroundService).lineLimit(1)
                    Spacer(minLength: 12)
                    Text(word).foregroundStyle(MacDesign.label2).lineLimit(1).fixedSize()
                }
                .padding(.horizontal, 12).padding(.vertical, 9)
                .macCard(padding: 0)
                .accessibilityElement(children: .ignore)
                .wgexAX(.onboarding, "serviceState", label: MacStrings.backgroundService)
                .accessibilityValue(word)
                if let problem = model.setupServiceProblem {
                    Text(problem).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                        .fixedSize(horizontal: false, vertical: true)
                        .wgexAX(.onboarding, "registrationProblem", label: problem)
                }
                if !model.canAdvance || next.step == .updatePending || next.step == .installAttention {
                    MacServiceNextStepView(
                        step: next,
                        simulateApproval: model.simulated && model.serviceState == .requiresApproval ? simulateApproval : nil,
                        isBusy: model.busy, isGuarded: model.hostGuarded, primaryIsDefault: !model.canAdvance, inSetup: true,
                        perform: perform,
                    )
                }
            }
        }

        private func perform(_ action: MacAppPagesPresentation.ServiceAction) {
            switch action {
            case .registerAgain: Task { await model.registerFromSetup() }
            case .openSettings: model.openApproval()
            case .verifyInstall: Task { await model.verifySecureInstall() }
            case .finishUpdate: Task { await model.finishUpdate() }
            }
        }
    }
#endif
