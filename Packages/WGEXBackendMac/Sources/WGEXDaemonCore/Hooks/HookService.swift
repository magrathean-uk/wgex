// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import Synchronization
import WGEXCore
import WGEXDaemonProtocol

/// What running one phase's hooks came to.
public enum HookPhaseOutcome: Sendable, Equatable {
    /// No consent record, or no hook in this phase: nothing ran.
    case nothingToRun
    /// A consent record exists but does not verify (altered file, or the profile's hook text changed since consent):
    /// nothing ran.
    case refused
    case completed
    /// A hook exited non-zero, timed out or could not start. `PreUp` stops at the first failure; the other phases run on.
    case failed
}

/// Time the hooks of one lifecycle operation may use together, counted to a fixed deadline. A start or stop runs under the
/// controller's 60 s operation watchdog, which abandons the generation (and blocks traffic) if the operation outlasts it, so
/// the deadline is derived from when the operation began: ``allowance(elapsed:)``. The hooks of one start (PreUp, PostUp)
/// or one stop (PreDown, PostDown) share it, besides the 30 s limit of each hook.
public final class HookBudget: Sendable {
    /// The controller's per-operation watchdog.
    public static let operationWatchdog: Duration = .seconds(60)
    /// Left for everything that is not a hook: the rest of the operation after the last hook has run.
    public static let margin: Duration = .seconds(10)

    /// What the hooks may still use when the operation began `elapsed` ago: `max(0, 60 s - elapsed - 10 s)`.
    public static func allowance(elapsed: Duration) -> Duration {
        max(.zero, operationWatchdog - elapsed - margin)
    }

    private let deadline: ContinuousClock.Instant

    /// A budget that ends `allowance` from now.
    public init(_ allowance: Duration) {
        deadline = ContinuousClock.now + max(.zero, allowance)
    }

    internal func available() -> Duration {
        max(.zero, ContinuousClock.now.duration(to: deadline))
    }
}

/// Consent, verification and execution of wg-quick hooks. The daemon runs only the text in its own consent record, after
/// proving that the record is intact and that the profile's current hook text still has the hash the user consented to.
public final class HookService: Sendable {
    public static let defaultTimeout: Duration = .seconds(30)

    private let store: any HookConsentStoring
    private let shell: any HookShelling
    private let paths: HookPathSafety
    private let timeout: Duration
    /// One tunnel-log line for a profile; the diagnostics ring redacts it when a client reads it.
    private let log: @Sendable (UUID, String) -> Void
    /// One line that may hold anything a hook printed or a path in its text; kept out of the diagnostics export.
    private let output: @Sendable (UUID, String) -> Void

    public init(
        store: any HookConsentStoring, shell: any HookShelling = SystemHookShell(), paths: HookPathSafety = HookPathSafety(),
        timeout: Duration = HookService.defaultTimeout,
        log: @escaping @Sendable (UUID, String) -> Void = { _, _ in },
        output: (@Sendable (UUID, String) -> Void)? = nil,
    ) {
        self.store = store; self.shell = shell; self.paths = paths; self.timeout = timeout; self.log = log
        self.output = output ?? log
    }

    // MARK: Consent

    /// Records consent for `profile`'s hooks if their hash is exactly `hash`, the hash the user was shown.
    public func grant(profile: TunnelProfile, hash: String) throws {
        guard let current = HookConsentRecord(profile: profile), current.hash == hash,
              !profile.hooks.contains(where: \.hasUnsafeCharacters),
              current.hooks.allSatisfy({ paths.firstUntrustedPath(in: $0.text) == nil })
        else { throw DaemonFailure.controllerInvalidConfiguration }
        try store.save(current)
    }

    public func revoke(_ profileID: UUID) throws {
        try store.remove(profileID)
    }

    public func removeAll() throws {
        try store.removeAll()
    }

    /// The hash consent stands for: the record is intact and equals the profile's current hook hash. Otherwise nil.
    public func consentedHash(for profile: TunnelProfile) -> String? {
        guard let record = try? store.load(profile.id), record.isIntact, record.hash == profile.hooksConsentHash else { return nil }
        return record.hash
    }

    /// True when a consent record is stored for `profileID` (or cannot be read, which is not the same as revoked).
    public func hasRecord(for profileID: UUID) -> Bool {
        do { return try store.load(profileID) != nil } catch { return true }
    }

    /// Drops a consent record the profile's hook text no longer matches (the text changed, or the hooks are gone).
    public func dropIfStale(for profile: TunnelProfile) throws {
        guard let record = try store.load(profile.id), record.hash != profile.hooksConsentHash else { return }
        try store.remove(profile.id)
    }

    // MARK: Running

    /// Runs the consented hooks of `phase` for `profile` on `interface`, in file order.
    public func run(
        _ phase: HookPhase, profile: TunnelProfile, interface: String, budget: HookBudget,
    ) async -> HookPhaseOutcome {
        let loaded: HookConsentRecord?
        do { loaded = try store.load(profile.id) } catch {
            log(profile.id, "\(phase.directive) hooks not run: the consent record could not be read")
            return .refused
        }
        guard let record = loaded else { return .nothingToRun }
        let commands = record.hooks.filter { $0.phase == phase }.map(\.text)
        guard !commands.isEmpty else { return .nothingToRun }
        guard record.isIntact, record.hash == profile.hooksConsentHash, Self.isSafeInterfaceName(interface),
              !record.hooks.contains(where: \.hasUnsafeCharacters)
        else {
            log(
                profile.id,
                "\(phase.directive) hooks not run: consent does not match the tunnel's hook text, or the interface name is unsafe",
            )
            return .refused
        }
        let ready = commands.map { $0.replacingOccurrences(of: "%i", with: interface) }
        var failed = false
        for (index, command) in ready.enumerated() {
            // The same rule as at consent, applied to this command right before it runs: an earlier hook of the phase may have
            // created or changed what it names. A refusal ends the phase.
            if let unsafe = paths.firstUntrustedPath(in: command) {
                log(profile.id, "\(phase.directive) hook \(index + 1) not run: a path in it is not owned by root or others can write to it")
                output(profile.id, "\(phase.directive): refused path \(unsafe)")
                return .refused
            }
            log(profile.id, "\(phase.directive) hook \(index + 1) of \(commands.count) started")
            let allowed = min(timeout, budget.available())
            guard allowed > .zero else {
                failed = true
                log(profile.id, "\(phase.directive) hook \(index + 1) not started: the time for this operation's hooks is used up")
                if phase == .preUp { break }
                continue
            }
            let result = await shell.run(command, timeout: allowed)
            Self.lines(of: result.output).forEach { output(profile.id, "\(phase.directive): \($0)") }
            if result.succeeded {
                log(profile.id, "\(phase.directive) hook \(index + 1) finished")
                continue
            }
            failed = true
            log(profile.id, "\(phase.directive) hook \(index + 1) \(Self.failure(result))")
            if phase == .preUp { break }
        }
        return failed ? .failed : .completed
    }

    /// `%i` goes into a shell command line, so the name must be a plain interface name.
    internal static func isSafeInterfaceName(_ name: String) -> Bool {
        !name.isEmpty && name.utf8.count <= 15 && name.utf8.allSatisfy {
            ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) || $0 == 0x2D || $0 == 0x5F
        }
    }

    private static func failure(_ result: HookShellResult) -> String {
        if result.timedOut { return "timed out and was killed" }
        if result.launchFailed { return "could not start" }
        if let status = result.exitStatus { return "failed with exit status \(status)" }
        return "was stopped"
    }

    /// At most 200 lines, whole: the diagnostics adapter shortens a long one without leaving half a key behind.
    private static func lines(of output: String) -> [String] {
        output.split(whereSeparator: \.isNewline).prefix(200).map(String.init)
    }
}
