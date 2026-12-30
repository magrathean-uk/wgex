// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol

/// wg-quick hooks run as root, so every rule here guards something an attacker or a mistake could turn into arbitrary
/// root execution: consent is pinned to exact text, only the daemon's copy runs, and a hook cannot outlive its limits.
private func hook(_ phase: HookPhase, _ text: String) -> HookLine {
    HookLine(phase: phase, text: text, classification: HookClassification(category: .notConvertible))
}

private func profile(_ hooks: [HookLine]) -> TunnelProfile {
    var profile = TunnelProfile(name: "Hooks")
    profile.hooks = hooks
    return profile
}

private var ample: HookBudget { HookBudget(.seconds(30)) }

private final class Scratch: Sendable {
    let directory: URL
    init() throws {
        directory = try StateDirectory.temporaryRoot().appendingPathComponent("wgex-hooks-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    deinit { try? FileManager.default.removeItem(at: directory) }
    func path(_ name: String) -> String {
        directory.appendingPathComponent(name).path
    }

    func read(_ name: String) -> String? {
        try? String(contentsOfFile: path(name), encoding: .utf8)
    }
}

private final class LogSink: Sendable {
    private let lines = Mutex<[String]>([])
    func add(_ line: String) {
        lines.withLock { $0.append(line) }
    }

    var all: [String] {
        lines.withLock { $0 }
    }
}

@Suite(.timeLimit(.minutes(1)))
private struct HookServiceTests {
    private func service(
        _ store: any HookConsentStoring = InMemoryHookConsentStore(), timeout: Duration = .seconds(10), sink: LogSink = LogSink(),
    ) -> HookService {
        // These tests run real commands that name scratch files in a user-owned temp folder; path safety has its own tests.
        HookService(
            store: store, paths: HookPathSafety(inspect: { _ in nil }, resolve: { $0 }), timeout: timeout,
            log: { _, line in sink.add(line) },
        )
    }

    private func consented(_ lines: [HookLine], store: any HookConsentStoring = InMemoryHookConsentStore()) throws
        -> (HookService, TunnelProfile)
    {
        let subject = profile(lines)
        let hooks = service(store)
        try hooks.grant(profile: subject, hash: #require(subject.hooksConsentHash))
        return (hooks, subject)
    }

    @Test
    func `a hash that is not the installed text's hash grants nothing`() throws {
        let store = InMemoryHookConsentStore()
        let subject = profile([hook(.postUp, "echo one")])
        let other = try #require(profile([hook(.postUp, "echo two")]).hooksConsentHash)
        #expect(throws: DaemonFailure.self) { try service(store).grant(profile: subject, hash: other) }
        #expect(try store.load(subject.id) == nil)
    }

    @Test(arguments: ConsentStoreKind.allCases)
    func `a profile whose hook text changed after consent runs nothing and drops the consent`(kind: ConsentStoreKind) async throws {
        let scratch = try Scratch(); let marker = scratch.path("ran")
        let store = try kind.make(in: scratch.directory)
        let (hooks, original) = try consented([hook(.postUp, "touch \(marker)")], store: store)
        var edited = original
        edited.hooks = [hook(.postUp, "touch \(marker); echo extra")]
        #expect(await hooks.run(.postUp, profile: edited, interface: "utun1", budget: ample) == .refused)
        #expect(scratch.read("ran") == nil)
        #expect(hooks.consentedHash(for: edited) == nil)
        try hooks.dropIfStale(for: edited)
        #expect(try store.load(original.id) == nil)
        #expect(await hooks.run(.postUp, profile: edited, interface: "utun1", budget: ample) == .nothingToRun)
    }

    @Test(arguments: ConsentStoreKind.allCases)
    func `a consent record whose text no longer matches its hash is refused`(kind: ConsentStoreKind) async throws {
        let scratch = try Scratch(); let marker = scratch.path("ran")
        let store = try kind.make(in: scratch.directory)
        let (hooks, subject) = try consented([hook(.postUp, "true")], store: store)
        var record = try #require(try store.load(subject.id))
        record.hooks = [.init(phase: .postUp, text: "touch \(marker)")] // the file altered, its hash kept
        try store.save(record)
        #expect(!record.isIntact)
        #expect(await hooks.run(.postUp, profile: subject, interface: "utun1", budget: ample) == .refused)
        #expect(scratch.read("ran") == nil)
    }

    @Test
    func `percent i is the interface name, and an unsafe name runs nothing`() async throws {
        let scratch = try Scratch()
        let (hooks, subject) = try consented([hook(.postUp, "echo %i-%i > \(scratch.path("name"))")])
        #expect(await hooks.run(.postUp, profile: subject, interface: "utun7", budget: ample) == .completed)
        #expect(scratch.read("name") == "utun7-utun7\n")
        #expect(await hooks.run(.postUp, profile: subject, interface: "utun7; touch \(scratch.path("evil"))", budget: ample) == .refused)
        #expect(scratch.read("evil") == nil)
    }

    @Test
    func `the hook sees only PATH`() async throws {
        let scratch = try Scratch()
        let (hooks, subject) = try consented([hook(.postUp, "/usr/bin/env > \(scratch.path("env"))")])
        #expect(await hooks.run(.postUp, profile: subject, interface: "utun1", budget: ample) == .completed)
        let shellAdded: Set = ["PWD", "OLDPWD", "SHLVL", "_"]
        let variables = (scratch.read("env") ?? "").split(separator: "\n").map(String.init)
            .filter { !shellAdded.contains(String($0.prefix { $0 != "=" })) }
        #expect(variables == ["PATH=/usr/bin:/bin:/usr/sbin:/sbin"])
    }

    @Test
    func `a hook that outlives its timeout is killed with everything it started`() async throws {
        let scratch = try Scratch(); let sink = LogSink()
        let subject = profile([hook(.postUp, "sleep 60 & echo $! > \(scratch.path("pid")); wait")])
        let hooks = service(timeout: .milliseconds(400), sink: sink)
        try hooks.grant(profile: subject, hash: #require(subject.hooksConsentHash))
        let began = ContinuousClock.now
        #expect(await hooks.run(.postUp, profile: subject, interface: "utun1", budget: ample) == .failed)
        #expect(ContinuousClock.now - began < .seconds(30)) // The child sleeps 60 s; half tells waiting from load.
        #expect(sink.all.contains { $0.contains("timed out and was killed") })
        let child = try #require(pid_t((scratch.read("pid") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)))
        var alive = true
        for _ in 0 ..< 100 where alive {
            alive = kill(child, 0) == 0
            if alive { try await Task.sleep(for: .milliseconds(50)) }
        }
        #expect(!alive)
    }

    @Test
    func `hook output reaches the tunnel log and a failing PreUp stops the phase`() async throws {
        let scratch = try Scratch(); let sink = LogSink()
        let store = InMemoryHookConsentStore()
        let subject = profile([
            hook(.preUp, "echo from-hook; exit 3"), hook(.preUp, "touch \(scratch.path("second"))"),
        ])
        let hooks = service(store, sink: sink)
        try hooks.grant(profile: subject, hash: #require(subject.hooksConsentHash))
        #expect(await hooks.run(.preUp, profile: subject, interface: "utun1", budget: ample) == .failed)
        #expect(sink.all.contains("PreUp: from-hook"))
        #expect(sink.all.contains { $0.contains("failed with exit status 3") })
        #expect(scratch.read("second") == nil)
    }

    @Test
    func `what a hook prints goes to its own place, whole, and the started and finished lines to the log`() async throws {
        let log = LogSink(), output = LogSink()
        struct Printing: HookShelling {
            func run(_: String, timeout _: Duration) async -> HookShellResult {
                HookShellResult(exitStatus: 0, output: String(repeating: "x", count: 900) + "\nsecond")
            }
        }
        let hooks = HookService(
            store: InMemoryHookConsentStore(), shell: Printing(), paths: HookPathSafety(inspect: { _ in nil }, resolve: { $0 }),
            log: { _, line in log.add(line) }, output: { _, line in output.add(line) },
        )
        let subject = profile([hook(.postUp, "tool")])
        try hooks.grant(profile: subject, hash: #require(subject.hooksConsentHash))
        #expect(await hooks.run(.postUp, profile: subject, interface: "utun1", budget: ample) == .completed)
        #expect(output.all == ["PostUp: " + String(repeating: "x", count: 900), "PostUp: second"])
        #expect(log.all == ["PostUp hook 1 of 1 started", "PostUp hook 1 finished"])
    }

    @Test
    func `a hook naming a file root does not own, or a folder others can write, is refused at consent and at run time`() async throws {
        // Ownership of the paths a hook names, as a table: "/ok" chain is root 755; "/home/u/tool" is the user's.
        let table: [String: HookPathMetadata] = [
            "/": .init(owner: 0, mode: 0o755), "/usr": .init(owner: 0, mode: 0o755), "/usr/bin": .init(owner: 0, mode: 0o755),
            "/usr/bin/true": .init(owner: 0, mode: 0o755), "/dev": .init(owner: 0, mode: 0o755),
            "/dev/null": .init(owner: 0, mode: 0o666, isCharacterDevice: true),
            "/home": .init(owner: 0, mode: 0o755), "/home/u": .init(owner: 501, mode: 0o755), "/home/u/tool": .init(
                owner: 501,
                mode: 0o755,
            ),
            "/opt": .init(owner: 0, mode: 0o755), "/opt/app": .init(owner: 0, mode: 0o775), "/opt/app/tool": .init(owner: 0, mode: 0o755),
            "/opt/acl": .init(owner: 0, mode: 0o755, aclWritable: true), "/opt/acl/tool": .init(owner: 0, mode: 0o755),
        ]
        let safety = HookPathSafety(inspect: { table[$0] }, resolve: { $0 })
        #expect(safety.firstUntrustedPath(in: "/usr/bin/true >/dev/null 2>&1; echo /not/there") == nil)
        #expect(safety.firstUntrustedPath(in: "/home/u/tool up") == "/home/u/tool")
        #expect(safety.firstUntrustedPath(in: "FOO=/opt/app/tool run") == "/opt/app", "a group-writable folder above a root file")
        #expect(safety.firstUntrustedPath(in: "/opt/acl/tool up") == "/opt/acl", "a folder an access control list opens")

        let store = InMemoryHookConsentStore()
        let hooks = HookService(store: store, shell: TracingShellStub(), paths: safety)
        let unsafe = profile([hook(.postUp, "/home/u/tool %i")])
        #expect(throws: (any Error).self) { try hooks.grant(profile: unsafe, hash: #require(unsafe.hooksConsentHash)) }
        #expect(try store.load(unsafe.id) == nil)

        // A record that was granted while the files were fine is refused once they are not.
        let fine = profile([hook(.postUp, "/usr/bin/true %i")])
        try hooks.grant(profile: fine, hash: #require(fine.hooksConsentHash))
        #expect(await hooks.run(.postUp, profile: fine, interface: "utun1", budget: ample) == .completed)
        let changed = HookService(
            store: store, shell: TracingShellStub(),
            paths: HookPathSafety(inspect: { $0 == "/usr/bin/true" ? .init(owner: 501, mode: 0o755) : table[$0] }, resolve: { $0 }),
        )
        #expect(await changed.run(.postUp, profile: fine, interface: "utun1", budget: ample) == .refused)
    }

    @Test
    func `a hook naming a file that does not exist yet is judged by the folders above it`() {
        let table: [String: HookPathMetadata] = [
            "/": .init(owner: 0, mode: 0o755), "/private": .init(owner: 0, mode: 0o755), "/private/tmp": .init(owner: 0, mode: 0o1777),
            "/tmp": .init(owner: 0, mode: 0o755), "/Users": .init(owner: 0, mode: 0o755), "/Users/x": .init(owner: 501, mode: 0o755),
            "/opt": .init(owner: 0, mode: 0o755),
        ]
        let safety = HookPathSafety(inspect: { table[$0] }, resolve: { $0 == "/tmp" || $0.hasPrefix("/tmp/") ? "/private" + $0 : $0 })
        #expect(safety.firstUntrustedPath(in: "/tmp/x.sh up") == "/private/tmp", "/tmp is a link to a sticky world-writable folder")
        #expect(safety.firstUntrustedPath(in: "/Users/x/bin/up.sh") == "/Users/x", "a folder the user owns")
        #expect(safety.firstUntrustedPath(in: "/opt/missing/up.sh") == nil, "a missing file under root-owned folders is fine")

        let store = InMemoryHookConsentStore()
        let hooks = HookService(store: store, shell: TracingShellStub(), paths: safety)
        let subject = profile([hook(.postUp, "/Users/x/bin/up.sh %i")])
        #expect(throws: (any Error).self) { try hooks.grant(profile: subject, hash: #require(subject.hooksConsentHash)) }
    }

    @Test
    func `the path check runs on each command right before it runs`() async throws {
        let store = InMemoryHookConsentStore()
        final class Flipping: HookShelling {
            let tampered = Mutex(false), ran = Mutex<[String]>([])
            func run(_ command: String, timeout _: Duration) async -> HookShellResult {
                ran.withLock { $0.append(command) }
                tampered.withLock { $0 = true } // the first hook changes what the second one names
                return HookShellResult(exitStatus: 0)
            }
        }
        let shell = Flipping()
        let safety = HookPathSafety(
            inspect: {
                $0 == "/opt/second" ? .init(owner: shell.tampered.withLock { $0 } ? 501 : 0, mode: 0o755) : $0 == "/opt" || $0 == "/" ?
                    .init(
                        owner: 0,
                        mode: 0o755,
                    ) : nil
            },
            resolve: { $0 },
        )
        let hooks = HookService(store: store, shell: shell, paths: safety)
        let subject = profile([hook(.postUp, "echo first"), hook(.postUp, "/opt/second")])
        try hooks.grant(profile: subject, hash: #require(subject.hooksConsentHash))
        #expect(await hooks.run(.postUp, profile: subject, interface: "utun1", budget: ample) == .refused)
        #expect(shell.ran.withLock { $0 } == ["echo first"])
    }

    @Test
    func `a hook with a control or format character is not consentable and not run`() async throws {
        let scratch = try Scratch(); let store = InMemoryHookConsentStore()
        let hooks = service(store)
        for text in ["echo a\nbad", "echo a\rbad", "echo a\u{0}bad", "echo \u{202E}evil", "echo a\u{200B}b"] {
            let subject = profile([hook(.postUp, text)])
            #expect(throws: (any Error).self, "\(text.debugDescription)") {
                try hooks.grant(profile: subject, hash: #require(subject.hooksConsentHash))
            }
        }
        // A record planted with such text and a matching hash is refused by the runner too.
        let planted = profile([hook(.postUp, "touch \(scratch.path("planted"))\ntrue")])
        try store.save(#require(HookConsentRecord(profile: planted)))
        #expect(await hooks.run(.postUp, profile: planted, interface: "utun1", budget: ample) == .refused)
        #expect(scratch.read("planted") == nil)
    }

    @Test
    func `the hook budget is what is left of the 60 second watchdog less a 10 second margin`() {
        #expect(HookBudget.allowance(elapsed: .zero) == .seconds(50))
        #expect(HookBudget.allowance(elapsed: .seconds(35)) == .seconds(15))
        #expect(HookBudget.allowance(elapsed: .seconds(50)) == .zero)
        #expect(HookBudget.allowance(elapsed: .seconds(75)) == .zero, "never negative")
    }

    @Test
    func `a hook skipped for lack of time is never logged as started`() async throws {
        let log = LogSink()
        let hooks = HookService(
            store: InMemoryHookConsentStore(), shell: TracingShellStub(), paths: HookPathSafety(inspect: { _ in nil }, resolve: { $0 }),
            log: { _, line in log.add(line) },
        )
        let subject = profile([hook(.postDown, "tool")])
        try hooks.grant(profile: subject, hash: #require(subject.hooksConsentHash))
        #expect(await hooks.run(.postDown, profile: subject, interface: "utun1", budget: HookBudget(.zero)) == .failed)
        #expect(log.all == ["PostDown hook 1 not started: the time for this operation's hooks is used up"])
    }

    @Test
    func `the hooks of one operation share a time budget`() async throws {
        let scratch = try Scratch()
        let (hooks, subject) = try consented([hook(.postDown, "touch \(scratch.path("late"))")])
        let spent = HookBudget(.zero)
        #expect(await hooks.run(.postDown, profile: subject, interface: "utun1", budget: spent) == .failed)
        #expect(scratch.read("late") == nil)
    }
}

/// A shell that succeeds without running anything.
private struct TracingShellStub: HookShelling {
    func run(_: String, timeout _: Duration) async -> HookShellResult {
        HookShellResult(exitStatus: 0)
    }
}

/// Keeps the tunnel-log lines the controller writes.
private final class CapturingDiagnostics: DaemonDiagnosticsProviding {
    private let lines = Mutex<[String]>([])
    var all: [String] {
        lines.withLock { $0 }
    }

    func recordEngine(_ message: String, date _: Date, profileID _: UUID?) {
        record(message)
    }

    func record(_ message: String) {
        lines.withLock { $0.append(message) }
    }

    func logs(since _: Date?, limit _: Int, visibleProfileIDs _: Set<UUID>) async throws -> [RedactedLogLine] { [] }
    func bundle(_: DiagnosticsRequest, visibleProfileIDs _: Set<UUID>) async throws -> DiagnosticsBundle {
        throw DaemonFailure.integrationNotImplemented("diagnostics")
    }
}

/// A shell that records each command in the harness trace instead of running it.
private struct TracingShell: HookShelling {
    let trace: HostTrace
    let failing: @Sendable (String) -> Bool
    func run(_ command: String, timeout _: Duration) async -> HookShellResult {
        try? trace.record("hook: " + command)
        return HookShellResult(exitStatus: failing(command) ? 1 : 0)
    }
}

/// Holds PreDown until the gate opens and reports a hook whose task was cancelled as killed, as the real shell does.
private struct HeldShell: HookShelling {
    let trace: HostTrace
    let gate: StepGate
    func run(_ command: String, timeout _: Duration) async -> HookShellResult {
        if command.hasPrefix("pre-down") {
            try? await gate.adapterCall(.stopBlocking, generation: .initial)
        }
        guard !Task.isCancelled else { return HookShellResult(exitStatus: nil) }
        try? trace.record("hook: " + command)
        return HookShellResult(exitStatus: 0)
    }
}

@Suite(.timeLimit(.minutes(1)))
private struct HookControllerTests {
    private static let lines = [
        hook(.preUp, "pre-up %i"), hook(.postUp, "post-up %i"), hook(.preDown, "pre-down %i"), hook(.postDown, "post-down %i"),
    ]

    private func harness(
        failing: @escaping @Sendable (String) -> Bool = { _ in false },
        diagnostics: any DaemonDiagnosticsProviding = UnavailableDaemonDiagnostics(),
        log: @escaping @Sendable (UUID, String) -> Void = { _, _ in },
    ) throws -> ControllerHarness {
        try ControllerHarness(diagnostics: diagnostics, hookLines: Self.lines, hooks: { trace in
            HookService(store: InMemoryHookConsentStore(), shell: TracingShell(trace: trace, failing: failing), log: log)
        })
    }

    private func consent(_ harness: ControllerHarness) async throws {
        let hash = try #require(harness.profile.hooksConsentHash)
        _ = try await harness.controller.setHooksConsent(harness.profile.id, hash: hash, uid: ControllerHarness.uid)
    }

    @Test
    func `the four phases run in wg-quick order around the interface coming up and going down`() async throws {
        let harness = try harness(); try await harness.install(); try await consent(harness)
        _ = try await harness.start()
        try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        let calls = harness.trace.calls
        func index(_ call: String) throws -> Int {
            try #require(calls.firstIndex(of: call), "\(call) missing from \(calls)")
        }
        #expect(try index("engine.create") < index("hook: pre-up utun-test"))
        #expect(try index("hook: pre-up utun-test") < index("engine.up"))
        #expect(try index("pf.connected") < index("hook: post-up utun-test"))
        #expect(try index("hook: post-up utun-test") < index("hook: pre-down utun-test"))
        #expect(try index("hook: pre-down utun-test") < index("pf.disconnecting"))
        #expect(try index("pf.disconnected") < index("hook: post-down utun-test"))
    }

    @Test
    func `a start in place runs the old tunnel's down hooks around its undo, before the new PreUp`() async throws {
        let harness = try harness(); try await harness.install(); try await consent(harness)
        _ = try await harness.start()
        let epoch = try await harness.start()
        #expect(await harness.controller.status.phase == .active(epoch))
        #expect(harness.trace.calls.filter { $0.hasPrefix("hook:") || $0 == "engine.shutdown" } == [
            "hook: pre-up utun-test", "hook: post-up utun-test",
            "hook: pre-down utun-test", "engine.shutdown", "hook: post-down utun-test",
            "hook: pre-up utun-test", "hook: post-up utun-test",
        ])
    }

    @Test
    func `a second stop during PreDown lets it finish, and each down hook runs once`() async throws {
        let log = CapturingDiagnostics(), gate = StepGate(point: .stopBlocking)
        let harness = try ControllerHarness(diagnostics: log, hookLines: Self.lines, hooks: { trace in
            HookService(store: InMemoryHookConsentStore(), shell: HeldShell(trace: trace, gate: gate))
        })
        try await harness.install(); try await consent(harness)
        _ = try await harness.start()
        let first = Task { try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid) }
        await gate.wait()
        let fenced = await harness.controller.currentGeneration
        #expect(await harness.controller.status.phase == .stopping(fenced, reason: .userRequested), "not connected while PreDown runs")
        let ended = Mutex(false)
        let second = Task {
            defer { ended.withLock { $0 = true } }
            try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        }
        // PreDown ignores cancellation, so the gate has to open however this wait ends.
        do {
            try await waitForCondition {
                await harness.controller.currentGeneration != fenced || ended.withLock { $0 }
            }
        } catch {
            await gate.release()
            _ = await first.result
            _ = await second.result
            throw error
        }
        #expect(await harness.controller.currentGeneration != fenced, "the second stop ended without superseding the first")
        await gate.release()
        _ = try await second.value
        _ = await first.result
        #expect(await harness.controller.status.phase == .idle)
        #expect(harness.trace.calls.filter { $0.contains("-down") } == ["hook: pre-down utun-test", "hook: post-down utun-test"])
        #expect(!log.all.contains { $0.contains("the daemon restarted") })
    }

    @Test
    func `without consent nothing runs even though the profile carries hooks`() async throws {
        let harness = try harness(); try await harness.install()
        _ = try await harness.start()
        try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        #expect(!harness.trace.calls.contains { $0.hasPrefix("hook:") })
    }

    @Test
    func `a failing PreUp aborts the connect and leaves nothing behind`() async throws {
        let harness = try harness(failing: { $0.hasPrefix("pre-up") }); try await harness.install(); try await consent(harness)
        await #expect(throws: (any Error).self) { _ = try await harness.start() }
        let calls = harness.trace.calls
        #expect(calls.contains("hook: pre-up utun-test"))
        #expect(!calls.contains("device.configure") && !calls.contains { $0.hasPrefix("hook: post-up") })
        #expect(calls.contains("engine.shutdown"))
        #expect(await harness.controller.hookSession == nil)
        #expect(harness.journal.snapshot().resources.isEmpty)
        if case .active = await harness.controller.status.phase { Issue.record("the failed connect reported an active tunnel") }
    }

    @Test
    func `a failing PostUp is logged and the tunnel stays up`() async throws {
        let logged = Mutex<[String]>([])
        let harness = try harness(failing: { $0.hasPrefix("post-up") }, log: { _, line in logged.withLock { $0.append(line) } })
        try await harness.install(); try await consent(harness)
        let epoch = try await harness.start()
        #expect(await harness.controller.status.phase == .active(epoch))
        #expect(harness.trace.calls.filter { $0.hasPrefix("hook: post-up") } == ["hook: post-up utun-test"])
        #expect(logged.withLock { $0.contains("PostUp hook 1 failed with exit status 1") })
    }

    @Test
    func `down hooks are skipped and logged when consent was revoked while the tunnel was up`() async throws {
        let log = CapturingDiagnostics()
        let harness = try harness(diagnostics: log); try await harness.install(); try await consent(harness)
        _ = try await harness.start()
        _ = try await harness.controller.setHooksConsent(harness.profile.id, hash: nil, uid: ControllerHarness.uid)
        try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        #expect(!harness.trace.calls.contains("hook: pre-down utun-test") && !harness.trace.calls.contains("hook: post-down utun-test"))
        #expect(log.all.contains("PreDown skipped: consent revoked") && log.all.contains("PostDown skipped: consent revoked"))
    }

    @Test
    func `a refused PreUp tells the user in the tunnel log and the tunnel connects without hooks`() async throws {
        let log = CapturingDiagnostics()
        let tampered = Mutex(false)
        let safety = HookPathSafety(
            inspect: { $0 == "/opt/tool" ? HookPathMetadata(owner: tampered.withLock { $0 } ? 501 : 0, mode: 0o755) : nil },
            resolve: { $0 },
        )
        let harness = try ControllerHarness(diagnostics: log, hookLines: [hook(.preUp, "/opt/tool %i")], hooks: { trace in
            HookService(
                store: InMemoryHookConsentStore(),
                shell: TracingShell(trace: trace, failing: { _ in false }),
                paths: safety,
                log: { _, line in log.record(line) },
            )
        })
        try await harness.install(); try await consent(harness)
        tampered.withLock { $0 = true }
        _ = try await harness.start()
        #expect(!harness.trace.calls.contains { $0.hasPrefix("hook:") })
        #expect(log.all.contains { $0.contains("not owned by root") })
        #expect(log.all.contains("PreUp hooks were refused and did not run; the tunnel connected without them"))
    }

    @Test
    func `consent is granted only for the installed text and reports the pinned hash`() async throws {
        let harness = try harness(); try await harness.install()
        let uid = ControllerHarness.uid
        await #expect(throws: (any Error).self) {
            _ = try await harness.controller.setHooksConsent(harness.profile.id, hash: String(repeating: "0", count: 64), uid: uid)
        }
        #expect(try await harness.controller.hooksConsent(harness.profile.id, uid: uid) == .hooksConsent(nil))
        try await consent(harness)
        #expect(try await harness.controller.hooksConsent(harness.profile.id, uid: uid) == .hooksConsent(harness.profile.hooksConsentHash))
        _ = try await harness.controller.setHooksConsent(harness.profile.id, hash: nil, uid: uid)
        #expect(try await harness.controller.hooksConsent(harness.profile.id, uid: uid) == .hooksConsent(nil))
    }

    @Test
    func `installing different hook text drops the consent`() async throws {
        let harness = try harness(); try await harness.install(); try await consent(harness)
        var edited = harness.profile
        edited.hooks[0] = hook(.preUp, "pre-up %i; echo more")
        let context = DaemonRequestContext(
            peer: VerifiedPeerIdentity(uid: ControllerHarness.uid, pid: 7, auditSessionID: 10, codeSigningVerdict: .requirementSatisfied),
            visibleProfileIDs: [harness.profile.id], clientBuild: 1,
        )
        #expect(await harness.controller.installProfileCAS(edited, expectedRevision: 1, context: context) == .profileRevision(2))
        #expect(try await harness.controller.hooksConsent(harness.profile.id, uid: ControllerHarness.uid) == .hooksConsent(nil))
        _ = try await harness.start()
        #expect(!harness.trace.calls.contains { $0.hasPrefix("hook:") })
    }
}
