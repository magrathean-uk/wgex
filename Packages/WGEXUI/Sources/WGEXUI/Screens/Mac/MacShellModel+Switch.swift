// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    package extension MacShellModel {
        /// Starting another tunnel while one is active: the service hands its intent to the new tunnel while it stops the old
        /// one, so its blocking rules never give way to an empty rule set. It must therefore know the new tunnel first, so the
        /// new tunnel is installed before the stop. False when the person kept an armed trial, or cancelled meanwhile.
        func switchFrom(_ active: UUID, to profile: TunnelProfile) async throws -> Bool {
            try await backend.install(profile)
            guard requestedProfileID == profile.id else { return false }
            let target = profile.id, hooks = daemonHooks
            // A tunnel that still awaits its first-connect test starts as the trial, which the service arms only while
            // nothing is intended: the old tunnel then gets an ordinary stop, with no hand-over. Nothing is given up by
            // that, because the new tunnel's kill switch is not applied until its test has passed.
            let handsOver = !awaitsFirstConnectTest(target)
            return try await stopAskingAboutTrial(
                applies: false,
                guarded: (handsOver ? hooks.stopCurrentForSwitchUnlessTrial.map { stop in { try await stop(target) } } : nil)
                    ?? hooks.stopCurrentUnlessTrial,
            ) {
                if handsOver, let stop = hooks.stopCurrentForSwitch {
                    try await stop(target)
                } else if let stop = hooks.stopCurrent {
                    try await stop()
                } else {
                    try await self.backend.stop(active)
                }
            }
        }
    }
#endif
