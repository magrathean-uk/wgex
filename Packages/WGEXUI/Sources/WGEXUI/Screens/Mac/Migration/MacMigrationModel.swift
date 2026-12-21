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

        /// A warning that an official WireGuard tunnel, or its On-Demand, is active again.
        public struct ReturnWarning: Equatable {
            public var names: [String]
            public var tunnelIsOn: Bool

            public var message: String {
                let list = MigrationNames.list(names)
                return tunnelIsOn ? MigrationCopy.returnedActive(list) : MigrationCopy.returnedOnDemand(list)
            }

            public var menuTitle: String { MigrationCopy.menuWarningTitle }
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
        /// The self-test failed; the cause in words.
        public internal(set) var selfTestFailure: String?

        /// Looks at the Mac's VPN services. The app installs the `scutil` scanner; the default sees nothing.
        @ObservationIgnored public var scan: () async -> MigrationScanResult = { .unavailable }
        /// The first-connect self-test seam (`FirstConnectSelfTesting`). Default: no test.
        @ObservationIgnored public var selfTest: any FirstConnectSelfTesting = NoOpFirstConnectSelfTest()
        /// Whether a WGEX tunnel is running, starting or set to start by itself; the shell installs it.
        @ObservationIgnored public var tunnelWanted: () -> Bool = { false }
        /// A first-connect or kill-switch step is running (the self-test takes minutes once real): no second one starts.
        public internal(set) var workInProgress = false
        /// Tunnels whose kill-switch save failed in this app run; retried after a relaunch, not in a loop.
        public internal(set) var applyAttempted: Set<UUID> = []
        @ObservationIgnored private var setupLook = 0
        @ObservationIgnored private var watchLook = 0

        public init() {}

        // MARK: Import

        public var importedCount: Int { importedIDs.count }

        public func recordImported(id: UUID, name: String) {
            guard !importedIDs.contains(id) else { return }
            importedIDs.append(id); importedNames.append(name)
        }

        /// Brings back what an unfinished run had saved (the shell reads it from the preferences record).
        package func restore(ids: [UUID], names: [String], killSwitch: Bool) {
            importedIDs = ids; importedNames = names; killSwitchChoice = killSwitch
        }

        /// Forgets any earlier look at WireGuard: the step must scan again before Continue is on.
        internal func invalidateTurnOffCheck() {
            setupLook += 1
            turnOffState = .notChecked; confirmedOff = false
        }

        /// A run of setup starts from nothing: earlier answers describe an earlier run.
        public func resetForSetup() {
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

        /// One look, for the watcher: on app start and when the menu opens. No timer and no loop.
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
            if scanWarning != dismissedWarning { dismissedWarning = nil }
        }

        /// Shown while an official WireGuard tunnel, or its On-Demand, is on and a WGEX tunnel is wanted. Dismissing hides
        /// that exact warning; a different one (other tunnels, or On-Demand turning into a running tunnel) shows again.
        public var returnWarning: ReturnWarning? {
            guard tunnelWanted(), let warning = scanWarning else { return nil }
            return warning == dismissedWarning ? nil : warning
        }

        /// What the last look says, whatever the user dismissed and whether or not a WGEX tunnel is wanted.
        private var scanWarning: ReturnWarning? {
            guard case let .scanned(scan)? = lastScan else { return nil }
            if !scan.activeOfficial.isEmpty { return ReturnWarning(names: scan.activeOfficial.map(\.name), tunnelIsOn: true) }
            if !scan.armedOfficial.isEmpty { return ReturnWarning(names: scan.armedOfficial.map(\.name), tunnelIsOn: false) }
            return nil
        }

        public func dismissReturnWarning() {
            dismissedWarning = returnWarning
        }
    }
#endif
