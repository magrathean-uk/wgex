// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// The tunnel page as plain rows (SPEC 5.2, 5.3), built from the shell so tests read it without a view. Saved rows
    /// always show; live rows show only while this tunnel is up, and a missing live value says "Unavailable".
    public struct MacTunnelPagePresentation: Equatable {
        /// The extra row in the status group (SPEC 5.3).
        public enum Extra: Equatable, Sendable {
            /// Blocked: offer the sign-in window, with the minutes from the Sign-in window setting.
            case signIn(note: String)
            /// Blocked, and Lockdown is on: no sign-in window is possible; the row says so in one line.
            case signInLockdown
            /// The sign-in window is open: offer to end it, and the one extension while the service says it is unused.
            case signInOpen(MacSignInExtension?)
            /// Unknown and the service does not answer: lead to the Background Service page.
            case serviceNotAnswering
            /// Unknown although the service answers: what it reports cannot be verified; lead to the same page.
            case serviceUnverified
            /// Unknown for a cause WGEX can name (where the app is, the install check, versions that do not fit): say it and lead
            /// to the same page, which has the button that resolves it.
            case serviceNeedsAttention(String)
        }

        public typealias Link = TunnelPageLink
        public typealias Row = TunnelPageRow
        public typealias Group = TunnelPageGroup

        public struct Status: Equatable, Sendable {
            public let state: MacTunnelState
            public let word: String
            /// The second line; nil for Inactive (SPEC E5).
            public let detail: String?
            /// The app's recovery and reporter lines, when the page shows the app's state.
            public let reason: String?
            public let reporter: String?
            /// While this tunnel's sign-in window is open: the sentence that says traffic is not protected. The countdown is the
            /// detail line.
            public let warning: String?
            /// While this tunnel's start has failed: what to do about it (another VPN in the way, or how to get names working
            /// again). Nil in every other state.
            public let failedNote: String?
            /// "Activate" or "Deactivate", never an on-demand title (D1).
            public let buttonTitle: String
            public let buttonEnabled: Bool
            public let extra: Extra?
        }

        public let title: String
        public let status: Status
        /// Groups after the status group, in SPEC 5.2 order: Traffic, Addresses, Server, Protection (with Exclusions, DEC-087),
        /// Advanced.
        public let groups: [Group]
        /// Every route over all servers, for the Routes sheet.
        public let routes: [String]
        /// Every exclusion in the core's spelling with its explicit state, for the Exclusions sheet.
        public let exclusions: [MacExclusionLine]

        public init(model: MacShellModel, profile: TunnelProfile) {
            title = profile.name
            let state = model.tunnelState(for: profile)
            let isActive = model.activeProfileID == profile.id
            let up = isActive && state.isUp
            let sample = up || (isActive && state == .blocked) ? model.liveSample : nil
            status = Self.status(model: model, profile: profile, state: state)
            routes = TunnelPageRows.uniqueRoutes(profile)
            let plainExclusions = profile.exclusions.entries.map(\.text)
            exclusions = MacExclusionLine.lines(plainExclusions, report: up ? model.status : nil)
            var groups: [Group] = []
            if up {
                groups.append(Self.traffic(model: model, sample: sample))
            } else if isActive, state == .blocked {
                groups.append(Group(id: "traffic", title: MacStrings.trafficGroup, rows: [
                    TunnelPageRows.handshakeRow(sample, now: model.now),
                    Row("transfer", MacStrings.downloadAndUpload, MacStrings.unavailable),
                ]))
            }
            var addresses = TunnelPageRows.addresses(profile, routes: routes)
            if up, let lookups = Self.lookups(profile, route: model.status.systemDNSRoute) {
                addresses.append(lookups)
            }
            if !addresses.isEmpty {
                groups.append(Group(id: "addresses", title: MacStrings.addresses, rows: addresses))
            }
            for (index, peer) in profile.peers.enumerated() {
                let title = profile.peers.count == 1 ? MacStrings.serverGroup : MacStrings.serverNumber(index + 1)
                let rows = TunnelPageRows.server(peer, index: index, up: up, sample: sample)
                groups.append(Group(id: "server.\(index)", title: title, rows: rows))
            }
            let notes = up ? TunnelPageRows.routeNotes(profile) + TunnelPageRows.exclusionNotes(model.status, profile: profile) : []
            groups.append(Group(id: "protection", title: MacStrings.protection, rows: [
                Row("killSwitch", MacStrings.killSwitch, model.killSwitchWord(for: profile), link: .protectionPage),
                Row(
                    "localNetwork", MacStrings.localNetwork,
                    model.blocksLocalNetwork(for: profile) ? MacStrings.localNetworkNotAllowed : MacStrings.localNetworkAllowed,
                    link: .protectionPage,
                ),
                TunnelPageRows.exclusionsRow(plainExclusions, shown: exclusions.map { MacStrings.exclusionEntry($0.entry, $0.stateText) }),
                Row("onDemand", MacStrings.connectOnDemand, Self.onDemandSummary(profile.onDemand), link: .onDemand),
                Row("startup", MacStrings.connectAutomatically, MacStartupOption(options: profile.macOptions).pageWord, link: .startup),
            ], note: notes.isEmpty ? nil : notes.joined(separator: "\n")))
            var advanced: [Row] = []
            if up {
                advanced.append(Row("interface", MacStrings.interface, sample?.interfaceName ?? MacStrings.unavailable))
            }
            advanced.append(Row("mtu", MacStrings.mtu, profile.interface.mtu.map(String.init) ?? MacStrings.automatic))
            advanced.append(TunnelPageRows.keyRow("publicKey", MacStrings.thisMacsPublicKey, profile.interface.publicKey))
            groups.append(Group(id: "advanced", title: MacStrings.advancedGroup, rows: advanced))
            self.groups = groups
        }

        /// Where name lookups go: the DNS row itself without DNS servers, or a row beside the listed ones when some lookups do not
        /// use them through the tunnel.
        private static func lookups(_ profile: TunnelProfile, route: SystemDNSRoute?) -> Row? {
            guard !profile.interface.dns.isEmpty else { return Row("dns", MacStrings.dns, MacStrings.dnsRoute(route)) }
            return MacStrings.lookupRoute(profile.protection.dnsPolicy, route: route).map { Row("nameLookups", MacStrings.nameLookups, $0) }
        }

        // MARK: Status

        private static func status(model: MacShellModel, profile: TunnelProfile, state: MacTunnelState) -> Status {
            var detail = state.detailLine(
                presentation: model.presentation,
                // A session first seen already running has no observed start: the duration is left out, never shown as a
                // placeholder (SPEC 2.5, #30).
                runningFor: state == .active ? model.traffic.startedAt.map { connectedDuration($0, now: model.now) } : nil,
            )
            if isPending(model, for: profile), let pending = model.pendingActionText {
                detail = pending
            }
            let ownsState = model.activeProfileID == nil || model.activeProfileID == profile.id || state == .unknown
            let showsApp = state != .inactive && ownsState
            // DEC-088: a tunnel saved without an address or a server blocks only Activate; the page says why under the status row.
            // The button runs the same effect as the menu row: one-off activate or deactivate, cancel for a start in flight, and
            // disarm-and-deactivate for an armed running tunnel, each with its own wording.
            let effect = model.tunnelEffect(profile)
            let enabled = model.canRunTunnelEffect(profile)
            let buttonTitle = switch effect {
            case .activate: MacStrings.activate
            case .deactivate: MacStrings.deactivate
            case .cancelActivation: MacStrings.cancel
            case .disableOnDemandAndDeactivate: MacStrings.disableOnDemandAndDeactivate
            }
            return Status(
                state: state,
                word: state.word(now: model.now),
                detail: detail,
                reason: showsApp ? model.presentation.recoveryDetail : nil,
                reporter: showsApp ? model.presentation.reporterDetail : nil,
                warning: Self.isSignInWindow(state) ? ProtectionWarnings.signInWindowOpen : nil,
                failedNote: showsApp && isActive(model, profile) ? failedNote(model) : nil,
                buttonTitle: buttonTitle,
                buttonEnabled: enabled,
                extra: extra(model: model, state: state),
            )
        }

        private static func isActive(_ model: MacShellModel, _ profile: TunnelProfile) -> Bool {
            model.activeProfileID == profile.id
        }

        /// The way out of a failed start, in the sentence the user needs: Deactivate, or Sign In to This Network… where the
        /// service offers it. With another VPN in the way it says to turn that off first, and without the keys how to hand them
        /// over.
        private static func failedNote(_ model: MacShellModel) -> String? {
            guard case let .failed(error, _, needsSecrets) = model.status.phase else { return nil }
            if needsSecrets, model.status.protection == .unprotected { return ReconnectingCopy.failedWithoutKeys }
            let wayOut = model.signInOffered ? ReconnectingCopy.failedWayOutWithSignIn : ReconnectingCopy.failedWayOut
            return error == .anotherVPNActive ? MigrationCopy.anotherVPNFailedNote + " " + wayOut : wayOut
        }

        private static func isSignInWindow(_ state: MacTunnelState) -> Bool {
            if case .signInWindow = state {
                return true
            }
            return false
        }

        private static func extra(model: MacShellModel, state: MacTunnelState) -> Extra? {
            switch state {
            case .blocked, .activating, .reconnecting, .notProtected:
                // Blocked, or a tunnel meant to be up that is connecting, reconnecting or failed (kill switch off).
                model.signInOffered
                    ? .signIn(note: MacStrings.signInOffer(minutes(model.preferences.global.captiveWindowSeconds)))
                    : (model.signInHeldBackByLockdown ? .signInLockdown : nil)
            case .signInWindow: .signInOpen(model.signInExtension)
            // The notice above every page already names the cause, with its button.
            case .unknown where model.serviceNotice != nil: nil
            case .unknown:
                switch model.serviceObstacle {
                case .notAnswering: .serviceNotAnswering
                case .unverified: .serviceUnverified
                case let .needsAttention(_, detail): .serviceNeedsAttention(detail)
                }
            default: nil
            }
        }

        /// The command in flight concerns this page's tunnel.
        private static func isPending(_ model: MacShellModel, for profile: TunnelProfile) -> Bool {
            switch model.pendingAction {
            case let .connecting(id), let .arming(id), let .disarming(id): id == profile.id
            case .disconnecting: model.activeProfileID == profile.id
            case nil: false
            }
        }

        private static func minutes(_ seconds: Int) -> String {
            let minutes = max(1, seconds / 60)
            return minutes == 1 ? MacStrings.text1Minute : MacStrings.minutes(String(minutes))
        }

        /// "45 s", "12 min", "3 h 12 min", "2 d 4 h".
        package static func connectedDuration(_ start: Date, now: Date) -> String {
            TunnelPageRows.connectedDuration(start, now: now)
        }

        /// "18 seconds ago", "1 minute ago", "2 hours ago".
        package static func longAgo(_ date: Date, now: Date) -> String {
            TunnelPageRows.longAgo(date, now: now)
        }

        // MARK: Groups

        private static func traffic(model: MacShellModel, sample: TunnelStatistics?) -> Group {
            let rates = model.liveRates(sample)
            // Without a fresh sample the last one of this run shows as stale, never as live or as zero (#44).
            let old = sample == nil ? model.statistics.flatMap { $0.generation == model.status.phase.generation?.rawValue ? $0 : nil } : nil
            return Group(id: "traffic", title: MacStrings.trafficGroup, rows: [
                Row(
                    "download",
                    MacStrings.download,
                    transfer(rates?.download, MacLiveTunnelValues.total(sample, received: true), old, true, model.now),
                ),
                Row(
                    "upload",
                    MacStrings.upload,
                    transfer(rates?.upload, MacLiveTunnelValues.total(sample, received: false), old, false, model.now),
                ),
                TunnelPageRows.handshakeRow(sample, now: model.now),
            ])
        }

        private static func transfer(_ rate: Double?, _ total: UInt64?, _ old: TunnelStatistics?, _ received: Bool, _ now: Date) -> String {
            guard rate != nil || total != nil else {
                if let old, let stale = MacLiveTunnelValues.total(old, received: received) {
                    return UIFormat.staleBytes(stale, since: old.sampledAt, now: now)
                }
                return MacStrings.unavailable
            }
            return MacStrings.rateAndTotal(
                rate.map(UIFormat.rate) ?? MacStrings.unavailable,
                total.map(UIFormat.bytes) ?? MacStrings.unavailable,
            )
        }

        /// "b5XqT0…F2s=": keys are shortened on screen and copied in full (SPEC 5.2).
        package static func shortKey(_ text: String) -> String {
            TunnelPageRows.shortKey(text)
        }

        /// The rule's network types and list, or "Off" when the tunnel has none.
        package static func onDemandSummary(_ policy: OnDemandPolicy) -> String {
            let form = MacOnDemandForm(policy: policy)
            guard form.isEnabled else { return MacStrings.off }
            let base = switch (form.ethernet, form.wifi) {
            case (true, true): MacStrings.onDemandEthernetAndWiFi
            case (true, false): MacStrings.onDemandEthernet
            default: MacStrings.onDemandWiFi
            }
            guard form.wifi, !form.networks.isEmpty else { return base }
            return switch form.match {
            case .any: base
            case .only: MacStrings.onDemandOnlyNetworks(base, form.networks.count)
            case .except: MacStrings.onDemandExceptNetworks(base, form.networks.count)
            }
        }
    }

    public extension MacStartupOption {
        /// The tunnel page's words for the start-up choice (SPEC 8.1).
        var pageWord: String {
            switch self {
            case .off: MacStrings.startupNever
            case .login: MacStrings.startupAtLogin
            case .boot: MacStrings.startupAtStartUp
            }
        }
    }

    public extension MacShellModel {
        /// The kill switch as a state word (SPEC 5.2). With a tunnel it is that tunnel's own, never from another tunnel's state;
        /// without one it reads the app-wide state (the Protection page, M07-T05).
        func killSwitchWord(for profile: TunnelProfile?) -> String {
            if let profile {
                return effectiveKillSwitchWord(for: profile)
            }
            if tunnelState == .unknown {
                return MacStrings.unavailable
            }
            return switch status.protection {
            // A connected tunnel is protected with its kill switch on or off, so only the service's own field answers. An older
            // service does not send it, and the page then claims nothing.
            case .protected: status.killSwitchActive.map { $0 ? MacStrings.killSwitchOn : MacStrings.off } ?? MacStrings.unavailable
            case .blocked: MacStrings.killSwitchBlocking
            case .captiveWindow: MacStrings.killSwitchPaused
            case .unprotected: MacStrings.off
            case .unsupported, .unknown: MacStrings.unavailable
            }
        }

        /// A tunnel's own row: always its own saved policy (kill switch or Lockdown), so a page never shows another
        /// tunnel's value. Only the connected tunnel's page adds what the daemon reports: traffic blocked now, the sign-in
        /// window open, or an applied state that differs from the saved one, which it says in words.
        private func effectiveKillSwitchWord(for profile: TunnelProfile) -> String {
            let inForce = profile.protection.killSwitchInForce
            let saved = inForce ? MacStrings.killSwitchOn : MacStrings.off
            guard activeProfileID == nil || activeProfileID == profile.id else { return saved }
            // Nothing is measured: the saved setting is not what is enforced, and the row does not say it is.
            if tunnelState == .unknown, activeProfileID == profile.id { return MacStrings.unavailable }
            guard tunnelState != .unknown else { return saved }
            let reported = inForce || activeProfileID == nil
            switch status.protection {
            case .blocked where reported: return MacStrings.killSwitchBlocking
            case .captiveWindow where reported: return MacStrings.killSwitchPaused
            default: break
            }
            // The service applies the kill switch when it connects, so a saved change reaches the packet filter only at the next
            // connect. The row never shows a state the system is not enforcing: when the service reports a different one in
            // force (`killSwitchActive`, answered with fresh verification), it says so in words. A service that does not report
            // the field (older) adds nothing. The global Lockdown blocks whatever the tunnel's own setting says, so with it on
            // the row says On: that is what is enforced.
            guard let applied = appliedKillSwitch(for: profile), applied != inForce else { return saved }
            if applied, status.lockdownActive == true { return MacStrings.killSwitchOn }
            return applied ? MacStrings.killSwitchOffAfterReconnect : MacStrings.killSwitchOnAfterReconnect
        }

        /// Whether a blocking kill switch (the tunnel's own or Lockdown) is in force for the connected `profile` right now, as the
        /// service reports it with fresh verification; nil for any other tunnel and when the service does not say.
        private func appliedKillSwitch(for profile: TunnelProfile) -> Bool? {
            guard activeProfileID == profile.id, tunnelState.isUp, status.serviceResponding, !status.verificationExpired else { return nil }
            return status.killSwitchActive
        }

        /// The Local network row, from the same facts as the Kill switch row: what is enforced for the connected tunnel, else the
        /// tunnel's own kill switch or the global Lockdown, which blocks the local network whatever the tunnel says.
        func blocksLocalNetwork(for profile: TunnelProfile) -> Bool {
            if let applied = appliedKillSwitch(for: profile) {
                return applied
            }
            return profile.protection.killSwitchInForce || status.lockdownActive ?? preferences.global.lockdown
        }
    }
#endif
