// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    @testable import WGEXUI

    /// #41: each setup, recovery and removal state names one next action before anything is pressed.
    private struct MacServiceNextStepTests {
        private typealias Presentation = MacAppPagesPresentation

        private func step(
            _ state: ServiceState, running: Bool = true, install: SecureInstallState = .verified,
            update: Bool = false, registration: Bool = false,
        ) -> Presentation.NextStep {
            Presentation.nextStep(
                state: state, running: running, install: install, updateAvailable: update, needsRegistration: registration,
            )
        }

        @Test
        func `each state leads with its own action`() {
            let approval = step(.requiresApproval, running: false)
            #expect(approval.step == .approvalPending && approval.primary == .openSettings)

            let starting = step(.enabled, running: false)
            #expect(starting.step == .starting && starting.primary == nil)
            #expect(starting.alternatives.contains(.registerAgain))

            let failed = step(.notRegistered, running: false, registration: true)
            #expect(failed.step == .registrationNeeded && failed.primary == .registerAgain)
            #expect(!failed.alternatives.contains(.registerAgain))

            let attention = step(.enabled, install: .needsAttention(.bundleWritable))
            #expect(attention.step == .installAttention)
            #expect(attention.primary == .verifyInstall(title: SecureInstallState.needsAttention(.bundleWritable).actionTitle ?? ""))
            #expect(attention.message == SecureInstallState.needsAttention(.bundleWritable).detail)

            // A misplaced app outranks everything, registration included, and offers no lead button that cannot succeed.
            for state in [ServiceState.enabled, .notRegistered, .requiresApproval] {
                let misplaced = step(state, running: false, install: .needsAttention(.notInApplications), registration: true)
                #expect(misplaced.step == .installAttention && misplaced.primary == nil)
                #expect(misplaced.message.hasPrefix("Move WGEX to the Applications folder"))
                #expect(misplaced.alternatives.contains(.registerAgain))
            }

            let update = step(.enabled, update: true)
            #expect(update.step == .updatePending && update.primary == .finishUpdate)
            // An older service of another protocol version refuses the connection: that is an update, not a slow start.
            #expect(step(.enabled, running: false, update: true).step == .updatePending)

            let ready = step(.enabled)
            #expect(ready.step == .ready && ready.primary == nil)

            // Not registered without a failed registration is never "allowed and running".
            for state in [ServiceState.notRegistered, .notFound] {
                #expect(step(state, running: false).step == .registering)
                #expect(step(state, running: false).message != MacStrings.nextStepReady)
            }

            // An install problem outranks a service that is still starting.
            let stopped = step(.enabled, running: false, install: .needsAttention(.bundleWritable))
            #expect(stopped.step == .installAttention && stopped.primary != nil)
        }

        @Test
        func `the lead action is never repeated among the alternatives and no control becomes unreachable`() {
            for state in [ServiceState.enabled, .requiresApproval, .notRegistered, .notFound] {
                for running in [false, true] {
                    for install in SecureInstallState.all {
                        for update in [false, true] {
                            let next = step(state, running: running, install: install, update: update, registration: state == .notFound)
                            if let primary = next.primary { #expect(!next.alternatives.contains(primary)) }
                            let reachable = Set(next.alternatives + [next.primary].compactMap(\.self))
                            #expect(reachable.contains(.openSettings) && reachable.contains(.registerAgain))
                            #expect(!update || reachable.contains(.finishUpdate))
                            if let title = install.actionTitle { #expect(reachable.contains(.verifyInstall(title: title))) }
                            #expect(!next.message.isEmpty)
                        }
                    }
                }
            }
        }

        /// Setup holds Continue until the app is secured, so its step is never "ready" before that and always says what to do.
        @Test
        func `setup leads with secure install once the service runs`() {
            func setup(_ install: SecureInstallState) -> Presentation.NextStep {
                Presentation.setupStep(step(.enabled, install: install), install: install)
            }
            let needed = setup(.needsAttention(.bundleWritable))
            #expect(needed.message == MacStrings.setupSecureInstall && needed.message.contains("administrator"))
            #expect(needed.primary == .verifyInstall(title: MacStrings.secureInstall))
            for install in [SecureInstallState.notReporting, .checking] {
                let waiting = setup(install)
                #expect(waiting.step == .installAttention && waiting.message == install.detail)
                #expect(waiting.primary == install.actionTitle.map { .verifyInstall(title: $0) })
            }
            #expect(setup(.verified).step == .ready)
            let approval = step(.requiresApproval, running: false, install: .notReporting)
            #expect(Presentation.setupStep(approval, install: .notReporting) == approval)
        }

        /// Secure install narrows who can change the app and does not end it (ADR-025, amendment). Setup and the guide say so
        /// in the same words.
        @Test
        func `setup and the guide name the same limits of secure install`() throws {
            let limits = "This makes it harder for other software to change WGEX, but does not rule it out: "
                + "software running in an administrator's account can still replace the app, "
                + "and software that had opened its files for writing before this step can still change them."
            var root = URL(filePath: #filePath)
            for _ in 0 ..< 5 {
                root.deleteLastPathComponent()
            }
            let guide = try String(contentsOf: root.appending(path: "docs/guide.md"), encoding: .utf8)
            #expect(MacStrings.setupSecureInstall.contains(limits))
            #expect(guide.contains(limits))
        }

        @Test
        func `the readiness gate is unchanged by the next step`() {
            // The gate is the model's `canAdvance`; the presentation never reports ready for a service that is not running.
            for running in [false, true] {
                let next = step(.enabled, running: running)
                #expect((next.step == .ready) == running)
            }
            #expect(step(.notRegistered).step != .ready && step(.notFound).step != .ready)
            #expect(step(.requiresApproval).step != .ready)
        }
    }

    /// #41: keeping profiles is the default decision; removing them is named, destructive and never on Return.
    @MainActor
    private struct MacUninstallDecisionTests {
        private func make(pending: MacPendingUninstall? = nil, daemonFails: Bool = false) -> MacUninstall {
            MacUninstall(
                steps: MacUninstallSteps(
                    uninstallDaemon: { _ in if daemonFails { throw ServiceError.unsupported } },
                    unregisterDaemon: {}, unregisterLoginItem: {}, removeAppData: {}, pending: { pending },
                ),
                errorCopy: { _ in "failed" },
            )
        }

        @Test
        func `the starting decision keeps profiles and answers Return`() {
            let uninstall = make()
            let decision = uninstall.decision
            #expect(!uninstall.removeProfilesAndSettings)
            #expect(decision.kind == .uninstall && !decision.removesProfiles)
            #expect(decision.triggersOnReturn && !decision.isDestructive)
            #expect(decision.title == MacStrings.uninstallEllipsis)
        }

        @Test
        func `choosing removal renames the button, marks it destructive and takes Return away`() {
            let uninstall = make()
            uninstall.removeProfilesAndSettings = true
            let decision = uninstall.decision
            #expect(decision.removesProfiles && decision.isDestructive && !decision.triggersOnReturn)
            #expect(decision.title != MacStrings.uninstallEllipsis && decision.title.contains("Remove Tunnels"))
            #expect(decision.consequence != make().decision.consequence)
        }

        @Test
        func `a retry keeps the choice that failed and its Return rule`() async {
            for removes in [false, true] {
                let uninstall = make(daemonFails: true)
                uninstall.removeProfilesAndSettings = removes
                await uninstall.run()
                let decision = uninstall.decision
                #expect(decision.kind == .retry && decision.removesProfiles == removes)
                #expect(decision.triggersOnReturn == !removes)
                #expect(decision.title.hasPrefix(MacStrings.tryAgain))
                #expect(removes == decision.title.contains("Remove Tunnels"))
            }
        }

        @Test
        func `finishing a previous removal is its own decision and follows the daemon's earlier choice`() async {
            for purge in [false, true] {
                let uninstall = make(pending: MacPendingUninstall(completed: false, purgeState: purge))
                await uninstall.checkAtLaunch()
                let decision = uninstall.decision
                #expect(uninstall.finishing && decision.kind == .finish)
                #expect(!uninstall.removeProfilesAndSettings)
                #expect(decision.removesProfiles == purge)
                #expect(decision.triggersOnReturn == !purge)
                #expect(decision.title.hasPrefix(MacStrings.finishUninstall))
                #expect(!uninstall.canChoosePurge)
            }
        }

        @Test
        func `cancelling a destructive choice does not preselect it next time`() {
            let uninstall = make()
            uninstall.removeProfilesAndSettings = true
            uninstall.dismissOffer()
            #expect(!uninstall.removeProfilesAndSettings)
            #expect(uninstall.decision.triggersOnReturn && !uninstall.decision.isDestructive)
        }

        @Test
        func `a finish never promises to delete the app's tunnels`() async {
            let uninstall = make(pending: MacPendingUninstall(completed: false, purgeState: true))
            await uninstall.checkAtLaunch()
            let decision = uninstall.decision
            #expect(!decision.title.contains("Tunnels") && decision.consequence == MacStrings.finishUninstallConsequenceClear)
            #expect(!decision.consequence.contains("deleted from this Mac"))
            let done = make(pending: MacPendingUninstall(completed: true, purgeState: true))
            await done.checkAtLaunch()
            #expect(!done.decision.isDestructive && done.decision.consequence == MacStrings.uninstallConsequenceKeep)
        }

        @Test
        func `a retried finish still says it clears only the service's data`() async {
            var daemonFails = true
            var appDataRemovals = 0
            let uninstall = MacUninstall(
                steps: MacUninstallSteps(
                    uninstallDaemon: { _ in if daemonFails { throw ServiceError.unsupported } },
                    unregisterDaemon: {}, unregisterLoginItem: {}, removeAppData: { appDataRemovals += 1 },
                    pending: { MacPendingUninstall(completed: false, purgeState: true) },
                ),
                errorCopy: { _ in "failed" },
            )
            await uninstall.checkAtLaunch()
            await uninstall.run()
            let retry = uninstall.decision
            #expect(retry.kind == .retry && retry.isDestructive && !retry.triggersOnReturn)
            #expect(retry.title == MacStrings.tryAgainAndClearServiceData)
            #expect(retry.consequence == MacStrings.finishUninstallConsequenceClear)
            daemonFails = false
            await uninstall.run()
            #expect(uninstall.phase == .finished && appDataRemovals == 0)
        }

        @Test
        func `cancelling a finish offer restores the ordinary keep decision`() async {
            let uninstall = make(pending: MacPendingUninstall(completed: false, purgeState: true))
            await uninstall.checkAtLaunch()
            uninstall.dismissOffer()
            #expect(uninstall.decision.kind == .uninstall && uninstall.decision.triggersOnReturn)
        }
    }
#endif
