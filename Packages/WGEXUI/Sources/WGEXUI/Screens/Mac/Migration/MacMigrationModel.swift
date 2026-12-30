// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(macOS)
    import Foundation
    import Observation
    import WGEXCore

    /// Transient state of the guided migration: the "Turn off WireGuard" check, the kill-switch choice, what this setup run
    /// imported, and what the "WireGuard is on again" watcher last saw. What must outlive the launch is in
    /// `MacMigrationRecord` (preferences); `MacShellModel+Migration` joins the two. Holds no keys.
    @MainActor @Observable
    public final class MacMigrationModel {
        /// What the step "Turn off WireGuard" shows.
        public enum TurnOffState: Equatable {
            case notChecked, checking, clear, unverified
            case tunnelActive([String])
            case onDemandArmed([String])
        }

        /// A warning that an official WireGuard tunnel, or its On-Demand, is active again, or that another VPN is on. Either
        /// part or both; equal warnings are the same warning, which is what a dismissal covers.
        public struct ReturnWarning: Equatable {
            public var names: [String]
            public var tunnelIsOn: Bool
            /// Other vendors' VPNs that are connected or connecting.
            public var otherVPNs: [String] = []

            public var message: String {
                var parts: [String] = []
                if !names.isEmpty {
                    let list = MigrationNames.list(names)
                    parts.append(tunnelIsOn ? MigrationCopy.returnedActive(list) : MigrationCopy.returnedOnDemand(list))
                }
                if !otherVPNs.isEmpty { parts.append(MigrationCopy.returnedOtherVPN(MigrationNames.list(otherVPNs))) }
                return parts.joined(separator: " ")
            }

            public var menuTitle: String { names.isEmpty ? MigrationCopy.menuOtherVPNTitle : MigrationCopy.menuWarningTitle }
        }

        // MARK: Setup

        public private(set) var turnOffState = TurnOffState.notChecked
        /// "I turned off every WireGuard tunnel and its On-Demand": the user's word when the check cannot see everything.
        public var confirmedOff = false
        /// "Continue Anyway…" is asking whether to go on with WireGuard still on.
        public var confirmingContinueAnyway = false
        /// "Block internet if the tunnel drops". Off unless the user turns it on.
        public var killSwitchChoice = false
        /// Tunnels this setup run saved, in order.
        public private(set) var importedIDs: [UUID] = []
        public private(set) var importedNames: [String] = []

        // MARK: After setup

        /// The last look for the watcher. Nil until the first one.
        public private(set) var lastScan: MigrationScanResult?
        public private(set) var dismissedWarning: ReturnWarning?
        /// The self-test failed; the cause in words. Dismissed by the person, or gone once a tunnel that waits for its first
        /// connection has connected again.
        public internal(set) var selfTestFailure: String?
        /// When the last test ended without a pass. Only a connection that began after it is tested: the test never runs twice on
        /// one connection, and a later connection of any waiting tunnel is not held back by the notice.
        public internal(set) var selfTestEndedAt: Date?
        /// Tunnels for which the service armed no trial in this app run: their own handshake stands in for the test.
        public internal(set) var testRefused: Set<UUID> = []
        /// The first-connection test is running: what the window shows, with Cancel Test. Nil while none runs.
        public internal(set) var firstConnect: FirstConnectProgress?
        /// The task the running test is in; Cancel Test cancels it.
        @ObservationIgnored internal var firstConnectTask: Task<FirstConnectSelfTestOutcome, Never>?
        /// The "keep the kill switch off or on" choice offered with a first tunnel added outside migration, and the tunnel it
        /// is offered for. Nil while no offer is showing.
        public internal(set) var killSwitchOfferID: UUID?
        public var killSwitchOfferChoice = false

        /// Looks at the Mac's VPN services. The app installs the `scutil` scanner; the default sees nothing.
        @ObservationIgnored public var scan: () async -> MigrationScanResult = { .unavailable }
        /// The first-connect self-test seam (`FirstConnectSelfTesting`). Default: no test.
        @ObservationIgnored public var selfTest: any FirstConnectSelfTesting = NoOpFirstConnectSelfTest()
        /// Whether a WGEX tunnel is running, starting or set to start by itself; the shell installs it.
        @ObservationIgnored public var tunnelWanted: () -> Bool = { false }
        /// Whether the official WireGuard app is installed, and a way to open it (never to start or stop its tunnel). The app
        /// installs both; the defaults say "not installed", so no button shows.
        @ObservationIgnored public var wireGuardInstalled: () -> Bool = { false }
        @ObservationIgnored public var openWireGuard: () -> Void = {}
        /// A first-connect or kill-switch step is running (the self-test takes minutes once real): no second one starts.
        public internal(set) var workInProgress = false
        /// Tunnels whose kill-switch save failed in this app run; retried after a relaunch, not in a loop.
        public internal(set) var applyAttempted: Set<UUID> = []
        @ObservationIgnored private var setupLook = 0
        @ObservationIgnored private var watchLook = 0

        public init() {}

        // MARK: Import

        public var importedCount: Int { importedIDs.count }

        /// Every official tunnel the last look saw, against what this run imported. Nil without a readable look.
        public var reconciliation: MigrationReconciliation? {
            guard case let .scanned(scan)? = lastScan else { return nil }
            return MigrationReconciliation(scan: scan, importedNames: importedNames)
        }

        /// The official app is not installed and the last look read this Mac's VPN services and found none of its tunnels. No
        /// look yet, or one that could not see everything, is not "absent".
        public var wireGuardAbsent: Bool {
            guard case let .scanned(scan)? = lastScan, scan.verdict == .clear, scan.officialTunnels.isEmpty else { return false }
            return !wireGuardInstalled()
        }

        /// The official tunnels the last look saw with On-Demand on.
        package var onDemandNames: [String] {
            guard case let .scanned(scan)? = lastScan else { return [] }
            return scan.officialTunnels.filter { $0.onDemand == .armed }.map(\.name)
        }

        public func recordImported(id: UUID, name: String) {
            guard !importedIDs.contains(id) else { return }
            importedIDs.append(id); importedNames.append(name)
        }

        /// Brings back what an unfinished run had saved (the shell reads it from the preferences record).
        package func restore(ids: [UUID], names: [String], killSwitch: Bool) {
            importedIDs = ids; importedNames = names; killSwitchChoice = killSwitch
        }

        /// Imported tunnels that WGEX no longer has: they are not counted as imported any more.
        package func forgetImported(_ gone: Set<UUID>) {
            let kept = zip(importedIDs, importedNames).filter { !gone.contains($0.0) }
            importedIDs = kept.map(\.0); importedNames = kept.map(\.1)
        }

        /// Forgets any earlier look at WireGuard: the step must scan again before Continue is on.
        internal func invalidateTurnOffCheck() {
            setupLook += 1
            turnOffState = .notChecked; confirmedOff = false
        }

        /// Setup left the step that looks: a look still in flight is discarded when it returns, so that it cannot replace
        /// what a newer watcher look saw. An answer already shown stays.
        internal func abandonTurnOffCheck() {
            setupLook += 1
            if turnOffState == .checking { turnOffState = .notChecked }
        }

        /// A run of setup starts from nothing: earlier answers describe an earlier run.
        public func resetForSetup() {
            setupLook += 1
            importedIDs = []; importedNames = []
            turnOffState = .notChecked; confirmedOff = false; killSwitchChoice = false; confirmingContinueAnyway = false
        }

        // MARK: Turn off WireGuard

        /// Continue is on when WireGuard is clear; when the check cannot tell, once the user has confirmed. Never while a
        /// tunnel or its On-Demand is seen to be on, and never while a look is running.
        public var canContinueFromTurnOff: Bool {
            switch turnOffState {
            case .clear: true
            case .unverified: confirmedOff
            case .notChecked, .checking, .tunnelActive, .onDemandArmed: false
            }
        }

        /// Looks again. A slower earlier look never overwrites a later one.
        public func checkWireGuard() async {
            setupLook += 1
            let mine = setupLook
            turnOffState = .checking
            let result = await scan()
            guard mine == setupLook else { return }
            turnOffState = Self.state(for: result)
            if turnOffState != .unverified { confirmedOff = false }
            // The same look is the watcher's newest: an older "still on" must not outlive the user turning WireGuard off.
            watchLook += 1
            lastScan = result
            clearStaleDismissal()
        }

        private static func state(for result: MigrationScanResult) -> TurnOffState {
            guard case let .scanned(scan) = result else { return .unverified }
            switch scan.verdict {
            case .tunnelActive: return .tunnelActive(scan.activeOfficial.map(\.name))
            case .onDemandArmed: return .onDemandArmed(scan.armedOfficial.map(\.name))
            case .unverified: return .unverified
            case .clear: return .clear
            }
        }

        // MARK: Watcher

        /// One look, for the watcher: on app start, when the menu opens, and when the network changes or the Mac wakes. No timer.
        public func refreshWatch() async {
            watchLook += 1
            let mine = watchLook
            let result = await scan()
            guard mine == watchLook else { return }
            lastScan = result
            clearStaleDismissal()
        }

        /// A dismissal only covers the warning that was dismissed while it stays up. Once a look shows no warning, or another
        /// one, the next appearance of the first is new.
        private func clearStaleDismissal() {
            // A look that could not be made says nothing about the state: a dismissal survives it.
            if case .unavailable? = lastScan { return }
            if scanWarning != dismissedWarning { dismissedWarning = nil }
        }

        /// Shown while an official WireGuard tunnel, its On-Demand, or another vendor's VPN is on and a WGEX tunnel is wanted.
        /// Dismissing hides that exact warning; a different one (other tunnels, or On-Demand turning into a running tunnel) shows again.
        public var returnWarning: ReturnWarning? {
            guard tunnelWanted(), let warning = scanWarning else { return nil }
            return warning == dismissedWarning ? nil : warning
        }

        /// What the last look says, whatever the user dismissed and whether or not a WGEX tunnel is wanted.
        private var scanWarning: ReturnWarning? {
            guard case let .scanned(scan)? = lastScan else { return nil }
            let others = scan.otherActiveVPNs.map(\.name)
            if !scan.activeOfficial.isEmpty {
                return ReturnWarning(names: scan.activeOfficial.map(\.name), tunnelIsOn: true, otherVPNs: others)
            }
            if !scan.armedOfficial.isEmpty {
                return ReturnWarning(names: scan.armedOfficial.map(\.name), tunnelIsOn: false, otherVPNs: others)
            }
            return others.isEmpty ? nil : ReturnWarning(names: [], tunnelIsOn: false, otherVPNs: others)
        }

        public func dismissReturnWarning() {
            dismissedWarning = returnWarning
        }
    }
#endif
