// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(iOS)
    import SwiftUI
    import WGEXCore

    internal extension IOSProtectionPage {
        /// The Kill switch, behind its confirmation. It can be turned off here as well as on; only always-on lockdown holds it,
        /// and the caption says so.
        var killSwitchSection: some View {
            Section {
                // The saved setting stays as it is during a Pause for Sign-In; the page says what is in force.
                if let pause = model.signInPause, pause.profileID == profileID {
                    VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                        Label(PlatformStrings.killSwitchPaused, systemImage: "pause.circle").font(IOSDesign.body.weight(.semibold))
                        IOSClockText(follows: true) { now in
                            Text(pause.countdown(at: now)).monospacedDigit()
                                .accessibilityIdentifier("wgex.protection.signInPause.countdown")
                        }
                        Text(PlatformStrings.signInPauseOpen).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    }
                    .accessibilityElement(children: .contain)
                    .accessibilityIdentifier("wgex.protection.signInPause")
                }
                Toggle(
                    PlatformStrings.killSwitch,
                    isOn: Binding(get: { draft?.killSwitchIsOn ?? false }, set: {
                        if $0 {
                            warning = true
                        } else {
                            draft?.chooseKillSwitch(false)
                        }
                    }),
                )
                .matchedTransitionSource(id: "force", in: transitions)
                .disabled(pausePresentation.switchDisabled || !(draft?.killSwitchIsEditable ?? true))
                .accessibilityIdentifier("wgex.protection.killSwitch")
            } footer: {
                VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                    // The switch holds the saved value; during the window it says so, and the note below would be false.
                    if let pause = pausePresentation.pause {
                        IOSClockText(follows: true) { now in
                            Text(pausePresentation.caption(savedOn: draft?.killSwitchIsOn ?? false, at: now) ?? pause.countdown(at: now))
                                .accessibilityIdentifier("wgex.protection.killSwitchSaved")
                        }
                    }
                    if let profile = model.profiles.first(where: { $0.id == profileID }),
                       let refusal = IOSSignInPause.lockdownRefusal(
                           for: profile, tunnelOn: model.isTunnelOn(profile.id), pause: model.signInPause,
                       )
                    {
                        Text(refusal).accessibilityIdentifier("wgex.protection.signInPauseLockdown")
                    }
                    // The running session has not taken the saved setting: the switch is not shown as simply on or off.
                    if model.signInPause?.profileID != profileID, let saved = pendingKillSwitch {
                        Text(saved ? PlatformStrings.killSwitchOnAfterRestart : PlatformStrings.killSwitchOffAfterRestart)
                            .font(IOSDesign.footer.weight(.semibold))
                            .accessibilityIdentifier("wgex.protection.killSwitchPending")
                    }
                    if pausePresentation.showsKillSwitchNote {
                        Text(PlatformStrings.killSwitchNote)
                    }
                    if draft?.killSwitchIsEditable == false {
                        Text(PlatformStrings.killSwitchHeldByLockdown)
                    } else if let warning = ProtectionWarnings.killSwitchTurnedOn(platform: .iOS) {
                        Text(warning)
                    }
                }
            }
        }

        private var pausePresentation: IOSKillSwitchPausePresentation {
            IOSKillSwitchPausePresentation(pause: model.signInPause, profileID: profileID)
        }

        /// The saved policy while it waits for the running tunnel to restart; nil when nothing waits.
        var pendingSaved: ProtectionPolicy? {
            guard let profileID, IOSProtectionDecisions.showsRestart(restartID: model.protectionRestartID, profileID: profileID),
                  let saved = model.profiles.first(where: { $0.id == profileID }) else { return nil }
            return saved.protection
        }

        /// The saved Kill switch value while it waits for the running tunnel to restart; nil when nothing waits.
        var pendingKillSwitch: Bool? {
            pendingSaved?.effectiveIOS.includeAllNetworks
        }
    }
#endif
