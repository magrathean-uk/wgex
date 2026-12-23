// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI

    /// Confirmation, progress, failure with retry, and the final screen of the uninstall (M05-T10).
    package struct MacUninstallSheet: View {
        @Environment(\.dismiss) private var dismiss
        @Bindable private var uninstall: MacUninstall

        package init(uninstall: MacUninstall) {
            self.uninstall = uninstall
        }

        package var body: some View {
            VStack(alignment: .leading, spacing: 12) {
                if uninstall.phase == .finished {
                    finished
                } else {
                    confirmation
                }
            }
            .buttonStyle(.macSecondary)
            .padding(20).frame(minWidth: 400, idealWidth: 460, maxWidth: 600)
            .background(MacDesign.pageBackground)
            .interactiveDismissDisabled(uninstall.isWorking || uninstall.phase == .finished)
        }

        @ViewBuilder private var confirmation: some View {
            let decision = uninstall.decision
            Text(uninstall.finishing ? MacStrings.finishUninstallingWGEX : MacStrings.uninstallWGEXQuestion)
                .font(MacDesign.heading)
            if uninstall.finishing {
                Text(finishExplanation(decision))
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text(MacStrings.uninstallEffects).fixedSize(horizontal: false, vertical: true)
                // Two named outcomes, the safe one first and selected. The destructive one is never the starting point.
                Picker(selection: $uninstall.removeProfilesAndSettings) {
                    Text(MacStrings.uninstallKeepChoice).tag(false)
                    Text(MacStrings.alsoRemoveProfilesAndSettings).tag(true)
                } label: {
                    Text(MacStrings.uninstallAfterLabel)
                }
                .pickerStyle(.radioGroup)
                .wgexControl(.service, "uninstallPurge", label: MacStrings.alsoRemoveProfilesAndSettings)
                .disabled(!uninstall.canChoosePurge)
            }
            Text(decision.consequence)
                .foregroundStyle(decision.isDestructive ? MacDesign.error : MacDesign.label2)
                .fixedSize(horizontal: false, vertical: true)
            if uninstall.isWorking {
                ProgressView(MacStrings.uninstalling).controlSize(.small)
            }
            if case let .failed(message) = uninstall.phase {
                Text(message).foregroundStyle(MacDesign.error).fixedSize(horizontal: false, vertical: true)
                    .wgexAX(.service, "uninstallError", label: message)
            }
            HStack {
                Spacer()
                Button(uninstall.finishing ? MacStrings.notNow : MacStrings.cancel) {
                    uninstall.dismissOffer()
                    dismiss()
                }
                .wgexControl(.service, "uninstallCancel", label: MacStrings.cancel)
                .keyboardShortcut(.cancelAction)
                .disabled(uninstall.isWorking)
                confirmButton(decision)
            }
        }

        private func finishExplanation(_ decision: MacUninstallDecision) -> String {
            if decision.removesProfiles {
                return MacStrings.finishUninstallRemovesExplanation
            }
            return uninstall.needsAdministrator ? MacStrings.finishUninstallResumeExplanation : MacStrings.finishUninstallExplanation
        }

        /// Keep-profiles decisions are the prominent default; removing tunnels is destructive and has no Return shortcut.
        @ViewBuilder private func confirmButton(_ decision: MacUninstallDecision) -> some View {
            if decision.triggersOnReturn {
                Button(decision.title) { Task { await uninstall.run() } }
                    .buttonStyle(.macPrimary)
                    .keyboardShortcut(.defaultAction)
                    .disabled(uninstall.isWorking)
                    .modifier(DecisionIdentity(retry: decision.kind == .retry, title: decision.title))
            } else {
                Button(decision.title, role: .destructive) { Task { await uninstall.run() } }
                    .buttonStyle(.macDestructive)
                    .disabled(uninstall.isWorking)
                    .modifier(DecisionIdentity(retry: decision.kind == .retry, title: decision.title))
            }
        }

        private struct DecisionIdentity: ViewModifier {
            let retry: Bool
            let title: String

            func body(content: Content) -> some View {
                if retry {
                    content.wgexControl(.service, "uninstallRetry", label: title)
                } else {
                    content.wgexControl(.service, "uninstallConfirm", label: title)
                }
            }
        }

        @ViewBuilder private var finished: some View {
            Text(MacStrings.wgexIsUninstalled).font(MacDesign.heading)
            if uninstall.serviceUnchecked {
                Text(MacStrings.uninstallServiceUnchecked).fixedSize(horizontal: false, vertical: true)
            }
            Text(MacStrings.wgexCanBeMovedToTheBin)
            HStack {
                Spacer()
                Button(MacStrings.quitWGEX) { uninstall.quit(dismissSheet: { dismiss() }) }
                    .wgexControl(.service, "uninstallQuit", label: MacStrings.quitWGEX)
                    .buttonStyle(.macPrimary)
                    .keyboardShortcut(.defaultAction)
            }
        }
    }

    package extension View {
        /// The main window's offer to finish an uninstall the daemon already holds (started from the CLI).
        func macUninstallOffer(_ uninstall: MacUninstall) -> some View {
            sheet(isPresented: Bindable(uninstall).finishOffered) { MacUninstallSheet(uninstall: uninstall) }
        }
    }
#endif
