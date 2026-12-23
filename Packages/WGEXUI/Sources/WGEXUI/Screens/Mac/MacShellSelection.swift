// SPDX-License-Identifier: MIT

#if os(macOS)
    import WGEXCore

    public extension MacShellModel {
        var selectedIsInactive: Bool {
            activeProfileID != nil && selectedProfileID != activeProfileID
        }

        /// The running tunnel; the selected one while none runs. Nil when the service runs a tunnel that is not in the list (its
        /// saved file cannot be read): another tunnel's name must never stand in for it.
        var activeProfile: TunnelProfile? {
            guard let activeProfileID else { return selectedProfile }
            return profiles.first { $0.id == activeProfileID }
        }

        var detailPresentation: ProtectionPresentation {
            guard selectedIsInactive, !connectionRequestInFlight else { return designPresentation }
            return .inactive(activeTunnel: activeProfile?.name ?? MacStrings.activeTunnel)
        }

        var displayedStatistics: TunnelStatistics? {
            selectedIsInactive ? nil : statistics
        }
    }
#endif
