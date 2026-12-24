// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(iOS)
    import SwiftUI
    import WGEXCore

    internal extension IOSTunnelPage {
        /// Pause for Sign-In: offered while the kill switch is in force on this running tunnel; while the window is open, the
        /// warning, the countdown and End Now. The Mac's sign-in window has this one place on iPhone and iPad.
        @ViewBuilder func signInPauseRows(_ profile: TunnelProfile) -> some View {
            if let pause = model.signInPause, pause.profileID == profileID {
                VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                    Label(PlatformStrings.signInPauseOpen, systemImage: "pause.circle").font(IOSDesign.body.weight(.semibold))
                    Text(PlatformStrings.signInPauseWarning).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    IOSClockText(follows: true) { now in
                        Text(pause.countdown(at: now)).monospacedDigit().accessibilityIdentifier("wgex.tunnel.signInPause.countdown")
                    }
                }
                .accessibilityElement(children: .contain)
                Button(PlatformStrings.signInPauseEnd) { Task { await model.endSignInPause() } }
                    .disabled(model.isBusy)
                    .accessibilityIdentifier("wgex.tunnel.signInPause.end")
            } else if let refusal = IOSSignInPause.lockdownRefusal(
                for: profile, tunnelOn: model.isTunnelOn(profileID), pause: model.signInPause,
            ) {
                Text(refusal).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                    .accessibilityIdentifier("wgex.tunnel.signInPauseLockdown")
            } else if IOSSignInPause.isOffered(for: profile, tunnelOn: model.isTunnelOn(profileID), pause: model.signInPause) {
                Button(PlatformStrings.signInPause) { confirmingPause = true }
                    .disabled(model.isBusy)
                    .accessibilityIdentifier("wgex.tunnel.signInPause")
                    .confirmationDialog(
                        PlatformStrings.signInPause, isPresented: $confirmingPause, titleVisibility: .visible,
                    ) {
                        Button(PlatformStrings.signInPause) { Task { await model.startSignInPause(profileID) } }
                            .accessibilityIdentifier("wgex.tunnel.signInPause.confirm")
                        Button(MacStrings.cancel, role: .cancel) {}
                    } message: {
                        Text(PlatformStrings.signInPauseWarning)
                    }
            }
        }
    }
#endif
