// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Observation
    import WGEXCore

    /// What the daemon reports about an uninstall it holds, read at launch (M05-T07 `UninstallProgress`).
    public nonisolated struct MacPendingUninstall: Sendable, Equatable {
        /// Every daemon step is done; only the background service and login item remain.
        public var completed: Bool
        /// The uninstall was asked to purge the daemon's state.
        public var purgeState: Bool
        /// The daemon has evidence that its executable was replaced after removal.
        public var relaunched: Bool

        public init(completed: Bool, purgeState: Bool, relaunched: Bool = false) {
            self.completed = completed
            self.purgeState = purgeState
            self.relaunched = relaunched
        }
    }

    /// Outcomes of a platform step that the sequence treats differently from an ordinary failure.
    public nonisolated enum MacUninstallProblem: Error, Sendable, Equatable {
        /// The service is not registered, or not allowed, and nothing answers: the daemon's own steps cannot run.
        case serviceAbsent
        /// macOS removed the registration, yet the service still answers.
        case serviceRemains
        /// The daemon took the uninstall and its answer never came.
        case resultUnknown
    }

    /// What the app remembers of an uninstall between launches. No tunnel data, only the place in the sequence.
    public nonisolated struct MacUninstallRecord: Codable, Equatable, Sendable {
        /// `MacUninstall.Stage` raw value of the next stage; 0 while no uninstall is under way.
        public var stage: Int
        /// The person chose to delete tunnels and settings as well.
        public var removesProfiles: Bool
        /// The uninstall was the daemon's own (started from the command line) and the app finishes it.
        public var finishing: Bool
        /// The daemon's steps were skipped because no service answered.
        public var serviceUnchecked: Bool
        /// The service was registered in this app and has not reported a verified install since.
        public var registeredAgain: Bool

        public init(
            stage: Int = 0, removesProfiles: Bool = false, finishing: Bool = false, serviceUnchecked: Bool = false,
            registeredAgain: Bool = false,
        ) {
            self.stage = stage
            self.removesProfiles = removesProfiles
            self.finishing = finishing
            self.serviceUnchecked = serviceUnchecked
            self.registeredAgain = registeredAgain
        }
    }

    /// Where ``MacUninstallRecord`` is kept. The default remembers nothing (previews, tests).
    @MainActor
    public struct MacUninstallMemory {
        public var load: () -> MacUninstallRecord?
        /// Nil forgets the record.
        public var save: (MacUninstallRecord?) -> Void

        public init(
            load: @escaping () -> MacUninstallRecord? = { nil }, save: @escaping (MacUninstallRecord?) -> Void = { _ in },
        ) {
            self.load = load
            self.save = save
        }
    }

    /// The uninstall's platform steps, supplied by the app composition (DEC-037). None of them registers anything.
    @MainActor
    public struct MacUninstallSteps {
        /// Asks for administrator approval and runs the daemon's `uninstall(purgeState:)`; returns when every daemon step is done.
        public var uninstallDaemon: (Bool) async throws -> Void
        /// Unregisters the background service through `ServiceController`.
        public var unregisterDaemon: () async throws -> Void
        /// Unregisters the login item through `ServiceController`.
        public var unregisterLoginItem: () async throws -> Void
        /// Deletes the app's profiles, keychain items and preferences.
        public var removeAppData: () async throws -> Void
        /// The uninstall the daemon holds, or nil when it holds none or cannot be reached.
        public var pending: () async -> MacPendingUninstall?
        /// Ends the app once the final screen is acknowledged.
        public var quit: () -> Void
        /// Remembers an unfinished uninstall for the next launch.
        public var memory: MacUninstallMemory
        /// Undoes the stop of preference writes that `removeAppData` began with, when WGEX is set up again instead.
        public var allowPreferenceWrites: () -> Void

        public init(
            uninstallDaemon: @escaping (Bool) async throws -> Void = { _ in throw ServiceError.unsupported },
            unregisterDaemon: @escaping () async throws -> Void = { throw ServiceError.unsupported },
            unregisterLoginItem: @escaping () async throws -> Void = { throw ServiceError.unsupported },
            removeAppData: @escaping () async throws -> Void = { throw ServiceError.unsupported },
            pending: @escaping () async -> MacPendingUninstall? = { nil },
            quit: @escaping () -> Void = {},
            memory: MacUninstallMemory = MacUninstallMemory(),
            allowPreferenceWrites: @escaping () -> Void = {},
        ) {
            self.uninstallDaemon = uninstallDaemon
            self.unregisterDaemon = unregisterDaemon
            self.unregisterLoginItem = unregisterLoginItem
            self.removeAppData = removeAppData
            self.pending = pending
            self.quit = quit
            self.memory = memory
            self.allowPreferenceWrites = allowPreferenceWrites
        }
    }

    /// The uninstall sequence: the daemon's uninstall, then the background service and the login item, then (only when the
    /// box is ticked) the app's own profiles, keys and preferences. Each stage runs once: a failure keeps its place, and a
    /// retry resumes there, so a daemon failure unregisters nothing and an unregister failure never repeats the daemon step.
    /// The place is remembered past the daemon step, so a new launch resumes there too. Setting WGEX up again ends it: the next
    /// uninstall starts at the daemon.
    @MainActor @Observable
    public final class MacUninstall {
        public enum Stage: Int, Comparable, Sendable {
            case daemon, daemonService, loginItem, appData, finished

            public static func < (lhs: Self, rhs: Self) -> Bool {
                lhs.rawValue < rhs.rawValue
            }
        }

        public enum Phase: Equatable {
            /// Waiting for the user to confirm.
            case idle
            case working
            /// The stage that failed is retried by `run()`.
            case failed(String)
            /// The final screen: WGEX can be moved to the Bin.
            case finished
        }

        /// "Also remove tunnels and settings", off by default. Fixed once the daemon step has succeeded.
        public var removeProfilesAndSettings = false
        public private(set) var phase = Phase.idle
        public private(set) var stage = Stage.daemon
        /// The daemon holds an uninstall started elsewhere (the CLI); the main window offers to finish it. It stays set
        /// through the final screen, which only Quit ends.
        public var finishOffered = false
        /// True when this run finishes an uninstall the daemon already holds.
        public private(set) var finishing = false
        /// The daemon step found no service to ask. The next `run()` removes the rest; Cancel goes back to the start.
        public private(set) var continuesWithoutService = false
        /// This run skipped the daemon's steps, which the final screen says.
        public private(set) var serviceUnchecked = false
        /// The service was registered in this app and has not been seen verified since: a completed uninstall the daemon still
        /// holds is an old one, which secure install clears.
        @ObservationIgnored private var registeredAgain: Bool
        /// Runs before `quit`, so the app stops writing preferences or profiles back after the removal.
        @ObservationIgnored public var beforeQuit: () -> Void = {}
        /// The daemon's own purge choice when finishing one it holds; the app's box stays off.
        @ObservationIgnored private var pendingPurge = false
        @ObservationIgnored private let steps: MacUninstallSteps
        @ObservationIgnored private let copy: (any Error) -> String

        public init(steps: MacUninstallSteps, errorCopy: @escaping (any Error) -> String = { MacErrorCopy(error: $0).message }) {
            self.steps = steps
            copy = errorCopy
            registeredAgain = steps.memory.load()?.registeredAgain ?? false
        }

        /// The production wiring: the shell's uninstall steps and its error copy.
        public convenience init(operations: MacShellOperations) {
            let errorCopy = operations.errorCopy
            self.init(steps: operations.uninstall, errorCopy: { errorCopy($0).message })
        }

        public var isWorking: Bool {
            phase == .working
        }

        /// The box can change only before the daemon step has succeeded or been given up, and never while finishing.
        public var canChoosePurge: Bool {
            (stage == .daemon || continuesWithoutService) && !finishing && !isWorking
        }

        /// Whether this run will delete tunnels and settings (the box). A finish never deletes the app's tunnels: while the daemon
        /// step is still to run it only clears the daemon's own state when that was asked, and afterwards nothing is destructive.
        public var removesProfilesAndSettings: Bool {
            finishing ? (pendingPurge && stage == .daemon) : removeProfilesAndSettings
        }

        /// The one confirming button: what it says, how it looks, and whether Return may press it.
        public var decision: MacUninstallDecision {
            let removes = removesProfilesAndSettings
            let kind: MacUninstallDecision.Kind = if continuesWithoutService {
                .removeRest
            } else if case .failed = phase {
                .retry
            } else {
                finishing ? .finish : .uninstall
            }
            return MacUninstallDecision(kind: kind, removesProfiles: removes, clearsServiceDataOnly: finishing && removes)
        }

        /// The daemon step asks for administrator approval only when it still has to run.
        public var needsAdministrator: Bool {
            stage == .daemon
        }

        /// Confirm and Retry both call this. A second call while one runs, or after the end, is ignored.
        public func run() async {
            guard phase != .working, phase != .finished else { return }
            phase = .working
            continuesWithoutService = false
            while stage != .finished {
                let (step, failure) = action(for: stage)
                do { try await step() } catch {
                    fail(error, copy: failure)
                    return
                }
                stage = Stage(rawValue: stage.rawValue + 1) ?? .finished
                steps.memory.save(stage == .finished ? nil : MacUninstallRecord(
                    stage: stage.rawValue, removesProfiles: removeProfilesAndSettings, finishing: finishing,
                    serviceUnchecked: serviceUnchecked,
                ))
            }
            // A finish offer stays presented: its sheet now shows the final screen and its Quit action.
            phase = .finished
        }

        /// Keeps the place and says what happened. Without a service to ask, the place moves past the daemon step, which can
        /// never succeed then, and the person decides whether to remove the rest.
        private func fail(_ error: any Error, copy failure: String) {
            switch error as? MacUninstallProblem {
            case .serviceAbsent:
                stage = .daemonService
                continuesWithoutService = true
                serviceUnchecked = true
                phase = .failed(MacStrings.uninstallServiceNotRunning)
            case .serviceRemains: phase = .failed(MacStrings.uninstallServiceRemains)
            case .resultUnknown: phase = .failed(MacStrings.uninstallResultUnknown)
            case nil: phase = .failed("\(failure) \(copy(error))")
            }
        }

        /// One stage's step and the copy shown when it fails. App data goes only when ticked, and never on a finish.
        private func action(for stage: Stage) -> (() async throws -> Void, String) {
            switch stage {
            case .daemon:
                let purge = finishing ? pendingPurge : removeProfilesAndSettings
                return ({ try await self.steps.uninstallDaemon(purge) }, MacStrings.uninstallDaemonFailed)
            case .daemonService: return (steps.unregisterDaemon, MacStrings.uninstallServiceFailed)
            case .loginItem: return (steps.unregisterLoginItem, MacStrings.uninstallServiceFailed)
            case .appData:
                let remove = removeProfilesAndSettings && !finishing
                return (remove ? steps.removeAppData : {}, MacStrings.uninstallAppDataFailed)
            case .finished: return ({}, "")
            }
        }

        /// An uninstall this app began and did not finish resumes at its own place, with its own choice about tunnels. Otherwise
        /// this reads the daemon once at launch. A completed uninstall (the CLI's) is finished without a second administrator
        /// prompt: only the two services remain. One still in progress resumes at the daemon step with its own purge choice.
        /// The app's profiles and keys are never removed by a finish. A completed uninstall is over once the service was registered
        /// again, in a new copy of the app or in this one: secure install is the next step then, not a finish.
        public func checkAtLaunch() async {
            guard phase == .idle, stage == .daemon, !finishing else { return }
            if let record = steps.memory.load(), let place = Stage(rawValue: record.stage), place > .daemon, place < .finished {
                finishing = record.finishing
                removeProfilesAndSettings = record.removesProfiles && !record.finishing
                serviceUnchecked = record.serviceUnchecked
                stage = place
                phase = .failed(MacStrings.uninstallNotFinished)
                finishOffered = true
                return
            }
            // The state is checked again after the read: the user may have started an uninstall meanwhile.
            guard let pending = await steps.pending(), !(pending.completed && (pending.relaunched || registeredAgain)),
                  phase == .idle, stage == .daemon else { return }
            finishing = true
            removeProfilesAndSettings = false
            stage = pending.completed ? .daemonService : .daemon
            pendingPurge = pending.purgeState
            finishOffered = true
        }

        /// The final screen's only action. The sheet is dismissed first (the offer's flag cleared, and `dismissSheet` for the
        /// host that presents it by its own state), then `steps.quit` runs: a sheet still attached blocks termination.
        public func quit(dismissSheet: () -> Void = {}) {
            guard phase == .finished else { return }
            beforeQuit()
            finishOffered = false
            dismissSheet()
            steps.quit()
        }

        /// The service was registered again, so an uninstall left half done is over: its place would make the next uninstall skip
        /// the daemon, which holds the tunnel and the firewall rules again.
        public func serviceRegistered() {
            guard phase != .working, phase != .finished else { return }
            startOver()
            registeredAgain = true
            steps.memory.save(MacUninstallRecord(registeredAgain: true))
        }

        /// The service runs with a verified install, which it never reports while it holds a completed uninstall.
        public func serviceVerified() {
            guard phase != .working, phase != .finished, registeredAgain || stage != .daemon else { return }
            if stage != .daemon {
                startOver()
            }
            registeredAgain = false
            steps.memory.save(nil)
        }

        /// Back to the full uninstall with the keep choice. The app writes its preferences again.
        private func startOver() {
            finishing = false
            pendingPurge = false
            removeProfilesAndSettings = false
            continuesWithoutService = false
            serviceUnchecked = false
            finishOffered = false
            stage = .daemon
            phase = .idle
            steps.allowPreferenceWrites()
        }

        /// Cancel or "Not Now". An ordinary uninstall keeps its place, failure included, for a later open, unless the place is
        /// only an offer to go on without the service. A declined finish offer resets the model fully, so a later Uninstall
        /// WGEX... is the full uninstall: the keep or purge choice (off), the administrator step and the daemon's own uninstall,
        /// which the daemon skips when it is already complete.
        public func dismissOffer() {
            finishOffered = false
            // A cancelled destructive choice is not remembered: keeping is the starting point again. Safe because the daemon
            // adopts the purge flag of the retry.
            if !finishing, stage == .daemon, !isWorking { removeProfilesAndSettings = false }
            guard finishing || continuesWithoutService, !isWorking else { return }
            startOver()
            steps.memory.save(registeredAgain ? MacUninstallRecord(registeredAgain: true) : nil)
        }
    }

    /// The confirming action of the uninstall sheet (#41). Keeping profiles is the default and the only decision Return may
    /// press; removing tunnels and settings is named in the title, drawn as destructive and never the default action.
    public nonisolated struct MacUninstallDecision: Equatable, Sendable {
        public enum Kind: Equatable, Sendable {
            case uninstall, retry, finish
            /// No service answered: remove what does not need it.
            case removeRest
        }

        public let kind: Kind
        public let removesProfiles: Bool
        /// The removal is a finish: it clears the service's data, and the tunnels saved in WGEX stay, also on a retry.
        public let clearsServiceDataOnly: Bool

        public var title: String {
            switch (kind, removesProfiles) {
            case (.uninstall, false): MacStrings.uninstallEllipsis
            case (.uninstall, true): MacStrings.uninstallAndRemoveTunnelsEllipsis
            case (.retry, false): MacStrings.tryAgain
            case (.retry, true): clearsServiceDataOnly ? MacStrings.tryAgainAndClearServiceData : MacStrings.tryAgainAndRemoveTunnels
            case (.removeRest, false): MacStrings.uninstallRemoveRest
            case (.removeRest, true): MacStrings.uninstallRemoveRestAndTunnels
            case (.finish, false): MacStrings.finishUninstall
            case (.finish, true): MacStrings.finishUninstallAndClearServiceData
            }
        }

        public var isDestructive: Bool {
            removesProfiles
        }

        /// Return presses only the keep-profiles decision.
        public var triggersOnReturn: Bool {
            !removesProfiles
        }

        /// A line under the choice that says what this press will do to tunnels, in words rather than colour alone.
        public var consequence: String {
            switch (clearsServiceDataOnly, removesProfiles) {
            case (true, _): MacStrings.finishUninstallConsequenceClear
            case (false, true): MacStrings.uninstallConsequenceRemove
            case (false, false): MacStrings.uninstallConsequenceKeep
            }
        }
    }
#endif
