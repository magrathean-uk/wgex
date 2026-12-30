// SPDX-License-Identifier: MIT
import Foundation
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// The journalled translation record at one load; `commit` is false for the syntax check (`-n`), which installs nothing.
package struct PFNATLoad: Sendable {
    package let sources: [String]?
    package let interfaces: [String]?
    package let commit: Bool

    package init(_ record: PFTokenState, commit: Bool) {
        sources = record.natSources; interfaces = record.natInterfaces; self.commit = commit
    }
}

/// A scripted pfctl that keeps the nat and filter rulesets of the anchor apart, as the kernel does (M08-T18). It also
/// checks the fail-closed invariant (R3, R4) after every command: the anchor changes only by an atomic commit of a whole
/// text. Any flush in the anchor, a committed filter without its final drop, or an empty commit straight after a text
/// with translation is recorded in `violations`.
package actor PFNATSystem: PacketFilterSystem {
    package static let finalDrop = "block drop quick all"
    package private(set) var calls: [[String]] = []
    /// What the anchor holds now, and the last text committed to it whole.
    package private(set) var loaded = ""
    package private(set) var committed = ""
    package private(set) var violations: [String] = []
    /// What the anchor held right after each entry of `calls`.
    package private(set) var anchorAfter: [String] = []
    /// Whether pf was enabled and the daemon's reference listed right after each entry of `calls`.
    package private(set) var ownedAfter: [Bool] = []
    private var natAnchor = true
    private var dropNAT = false
    private var fault: Fault?
    private var killFailures = 0
    private var flush = FlushOutcome.clean
    private var failingFlushes: Set<String> = []
    private var blockingLoadFailures = 0
    private var natCommitFails = false
    private var releaseFails = false
    private var referenced = true
    private var blockingFilterReadFails = false
    private var emptyFilterReadFails = false
    private var stateReadFails = false
    private var stateReadFailures = 0, blockingFailsAfterEmptyCommit = false, referenceReadFailures = 0
    private var emptyCommitFails = false, canaryReadFails = false, referenceReadFailsAfterRelease = 0
    private var evaluationBreak: Evaluation?
    private var enabled = true, parentAttached = true
    private var evaluations: UInt64 = 0
    private var states: [String] = []
    private var journalProbe: (@Sendable () -> PFTokenState)?
    /// The journalled translation record at each load of a text with a nat section, before pfctl sees it (M08-T19).
    package private(set) var journalAtNATLoads: [PFNATLoad] = []

    package enum Fault: Sendable, CaseIterable {
        case natReadError, natMismatch, filterReadError, filterMismatch, canaryReadError, tableError
    }

    package enum FlushOutcome: Sendable { case clean, fails, leavesStates }
    package enum Evaluation: Sendable { case pfDisabled, parentDetached }

    package init() {}

    /// The canary packet: counted only while pf is enabled and the main ruleset calls the stock anchor.
    package func probe() {
        if enabled, parentAttached {
            evaluations += 1
        }
    }

    /// `.fails` makes the en0 flush fail; `.leavesStates` makes every flush succeed without removing a state.
    package func flushOutcome(_ value: FlushOutcome) {
        flush = value
        failingFlushes = value == .fails ? failingFlushes.union(["en0"]) : failingFlushes.subtracting(["en0"])
    }

    package func failFlush(on interface: String) {
        failingFlushes.insert(interface)
    }

    /// The next `count` loads of a text without translation (the blocking replacement) fail before their commit.
    package func failBlockingLoads(_ count: Int = .max) {
        blockingLoadFailures = count
    }

    /// From now on a commit of a text with a nat section fails; pfctl's commit is atomic, so the anchor keeps its text.
    package func failNATCommits() {
        natCommitFails = true
    }

    /// `-X` (the token release) fails after it took effect (M08-T19b): the reference is dropped and pf, whose only
    /// reference it was, is disabled, yet pfctl reports failure.
    package func failRelease() {
        releaseFails = true
    }

    /// pf is disabled from outside; `-e` or `-E` enables it again.
    package func disable() {
        enabled = false
    }

    /// Another program loads a main rule set without `anchor "com.apple/*"`: pf no longer evaluates WGEX's rules.
    package func detachParent() {
        parentAttached = false
    }

    /// The daemon's reference disappears from `-s References` until the next `-E`.
    package func dropReference() {
        referenced = false
    }

    /// `-sr` fails while the anchor holds a text without translation.
    package func failBlockingFilterReads() {
        blockingFilterReadFails = true
    }

    package func failStateReads() {
        stateReadFails = true
    }

    /// pf stops evaluating the anchor right after the next commit of a nat section.
    package func breakEvaluationOnNATLoad(_ value: Evaluation) {
        evaluationBreak = value
    }

    package func removeNATAnchor() {
        natAnchor = false
    }

    package func dropNATOnLoad() {
        dropNAT = true
    }

    /// The fault hits each read-back while the loaded text holds a nat section.
    package func inject(_ value: Fault) {
        fault = value
    }

    package func failKills(_ count: Int) {
        killFailures = count
    }

    /// Clears every injected failure and restores evaluation while the reference is held; the anchor and the states stay.
    package func heal() {
        fault = nil; killFailures = 0; flush = .clean; failingFlushes = []; blockingLoadFailures = 0; referenceReadFailures = 0
        natCommitFails = false; releaseFails = false; blockingFilterReadFails = false; stateReadFails = false
        emptyFilterReadFails = false; stateReadFailures = 0; blockingFailsAfterEmptyCommit = false; emptyCommitFails = false
        evaluationBreak = nil; enabled = enabled || referenced; parentAttached = true; canaryReadFails = false
    }

    package static func sections(_ text: String) -> (nat: [String], filter: [String]) {
        let lines = text.split(separator: "\n").map(String.init)
        return (lines.filter { $0.hasPrefix("nat ") }, lines.filter { !$0.hasPrefix("nat ") && !$0.hasPrefix("table ") })
    }

    /// The injected failure for this command, or nil for the normal answer.
    private func injected(_ arguments: [String], input: Data) -> PFCommandResult? {
        if arguments.first == "-k", killFailures > 0 {
            killFailures -= 1
            return PFCommandResult(status: 1)
        }
        if failsStateCommand(arguments) || failsLoad(arguments, text: String(decoding: input, as: UTF8.self)) {
            return PFCommandResult(status: 1)
        }
        return injectedReadBack(arguments)
    }

    private func failsStateCommand(_ arguments: [String]) -> Bool {
        let flush = arguments.count == 4 && arguments[0] == "-i" && arguments[2 ... 3] == ["-F", "states"]
        let stateRead = arguments == ["-s", "states"]
        return (flush && failingFlushes.contains(arguments[1])) || (stateRead && (stateReadFails || consumeStateReadFailure()))
            || consumeReferenceReadFailure(arguments)
    }

    /// A blocking load failing before its commit, a nat commit or the blocking read-back.
    private func failsLoad(_ arguments: [String], text: String) -> Bool {
        let load = arguments.last == "-" && arguments.contains("-f")
        if load, arguments.contains("-n"), !text.isEmpty, !text.contains("nat on"), blockingLoadFailures > 0 {
            blockingLoadFailures -= 1
            return true
        }
        let filterRead = arguments == ["-a", "com.apple/wgex", "-sr"]
        let blockingRead = filterRead && !loaded.isEmpty && !loaded.contains("nat on")
        return (load && !arguments.contains("-n") && text.contains("nat on") && natCommitFails)
            || (load && !arguments.contains("-n") && text.isEmpty && emptyCommitFails)
            || (blockingRead && blockingFilterReadFails) || (filterRead && loaded.isEmpty && emptyFilterReadFails)
            || (canaryReadFails && arguments == ["-a", "com.apple/wgex", "-vsr"])
    }

    /// The injected read-back fault while the loaded text holds a nat section.
    private func injectedReadBack(_ arguments: [String]) -> PFCommandResult? {
        guard let fault, loaded.contains("nat on") else { return nil }
        if fault == .tableError {
            return arguments.contains("-T") ? PFCommandResult(status: 1) : nil
        }
        guard arguments.count == 3, arguments[0 ... 1] == ["-a", "com.apple/wgex"] else { return nil }
        switch (fault, arguments[2]) {
        case (.natReadError, "-sn"), (.filterReadError, "-sr"), (.canaryReadError, "-vsr"): return PFCommandResult(status: 1)
        case (.natMismatch, "-sn"): return PFCommandResult(stdout: "")
        case (.filterMismatch, "-sr"): return PFCommandResult(stdout: "pass quick all no state\n")
        default: return nil
        }
    }

    package func enable(
        deadline: TimeInterval,
        beforeExec: @escaping @Sendable (Int32) throws -> Void,
    ) async throws -> PFCommandResult {
        try beforeExec(123)
        return try run(arguments: ["-E"], input: Data(), deadline: deadline)
    }

    package func run(arguments: [String], input: Data, deadline _: TimeInterval) throws -> PFCommandResult {
        calls.append(arguments)
        defer { checkInvariant(arguments); anchorAfter.append(loaded); ownedAfter.append(enabled && referenced) }
        if arguments.contains("-f"), String(decoding: input, as: UTF8.self).contains("nat on"), let journalProbe {
            journalAtNATLoads.append(.init(journalProbe(), commit: !arguments.contains("-n")))
        }
        if let result = injected(arguments, input: input) {
            return result
        }
        if arguments.count == 2, arguments[0] == "-k" {
            // pfctl prints an IPv4 host `a.b.c.d:port` and an IPv6 host `addr[port]` (M08-T20).
            states.removeAll { $0.contains(arguments[1] + ":") || $0.contains(arguments[1] + "[") }
        }
        if arguments.starts(with: ["-a", "com.apple/wgex"]) {
            return anchorAnswer(Array(arguments.dropFirst(2)))
        }
        return try answer(arguments, input: input)
    }

    /// The invariant (M08-T18 R3, R4), checked after every command: no partial rule surgery anywhere.
    private func checkInvariant(_ arguments: [String]) {
        if arguments.starts(with: ["-a", "com.apple/wgex"]), arguments.contains("-F") {
            violations.append("the anchor was flushed: \(arguments)")
        }
        if loaded != committed {
            violations.append("the anchor is not the last committed text after \(arguments)")
        }
        if !committed.isEmpty, Self.sections(loaded).filter.last != Self.finalDrop {
            violations.append("a filter without its final drop after \(arguments)")
        }
    }

    /// The token commands: `-E` enables and adds the reference, `-e` enables, `-X` drops the reference. The daemon's is the
    /// only reference, so releasing it disables pf, as the macOS fixture shows (release.txt:3, info-after.txt:1, M08-T19 R2).
    private func tokenAnswer(_ arguments: [String]) throws -> PFCommandResult? {
        switch arguments.first {
        case "-E":
            enabled = true; referenced = true
            return try PFCommandResult(stderr: PFTranscripts.read("enable", token: "99"))
        case "-e":
            enabled = true
        case "-X":
            // A release fault hits after the reference is dropped (M08-T19b).
            referenced = false; enabled = false; referenceReadFailures = releaseFails ? referenceReadFailsAfterRelease : 0
            guard !releaseFails else { return PFCommandResult(status: 1) }
        default:
            guard arguments == ["-s", "References"] else { return nil }
            let rows: [PFTranscripts.Reference] = referenced ? [.init(pid: 123, token: "99")] : []
            return try PFCommandResult(stdout: PFTranscripts.references(rows), stderr: PFTranscripts.preamble)
        }
        return PFCommandResult(stderr: PFTranscripts.preamble)
    }

    private func answer(_ arguments: [String], input: Data) throws -> PFCommandResult {
        if let result = try tokenAnswer(arguments) {
            return result
        }
        switch arguments {
        case ["-s", "info"]: return try PFCommandResult(stdout: PFTranscripts.enabledInfo(enabled), stderr: PFTranscripts.preamble)
        case ["-s", "rules"]: return try PFCommandResult(stdout: mainRules(), stderr: PFTranscripts.preamble)
        case ["-s", "states"]: return PFCommandResult(stdout: states.map { $0 + "\n" }.joined())
        case ["-a", "com.apple", "-s", "Anchors"]: return PFCommandResult(stdout: loaded.isEmpty ? "" : "  com.apple/wgex\n")
        case ["-s", "nat"]:
            return PFCommandResult(stdout: (natAnchor ? "nat-anchor \"com.apple/*\" all\n" : "") + "rdr-anchor \"com.apple/*\" all\n")
        case ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]:
            commit(String(decoding: input, as: UTF8.self))
            return PFCommandResult(stderr: PFTranscripts.preamble)
        default:
            if arguments.count == 4, arguments[0] == "-i", arguments[2 ... 3] == ["-F", "states"] {
                states.removeAll { flush != .leavesStates && $0.hasPrefix(arguments[1] + " ") }
            }
            return PFCommandResult(stderr: PFTranscripts.preamble)
        }
    }

    /// The main ruleset; a detached parent has lost its `anchor "com.apple/*"` line.
    private func mainRules() throws -> String {
        let main = try PFTranscripts.stdout("rules")
        return parentAttached ? main : main.split(separator: "\n").filter { !$0.hasPrefix("anchor ") }.map { $0 + "\n" }.joined()
    }

    /// A committed ruleset starts with fresh counters, as pf's do.
    private func commit(_ text: String) {
        if text.isEmpty, committed.contains("nat on") {
            violations.append("the anchor was emptied straight from translation")
        }
        loaded = text; committed = text; evaluations = 0
        armBlockingFailures(after: text)
        guard text.contains("nat on"), let cause = evaluationBreak else { return }
        evaluationBreak = nil
        if cause == .pfDisabled {
            enabled = false
        } else {
            parentAttached = false
        }
    }

    /// `pfctl -a com.apple/wgex <arguments>`: the anchor's read-backs and flushes.
    private func anchorAnswer(_ arguments: [String]) -> PFCommandResult {
        let lines = loaded.split(separator: "\n").map(String.init)
        let (nat, filter) = Self.sections(loaded)
        switch arguments {
        case ["-F", "nat"]: loaded = lines.filter { !$0.hasPrefix("nat ") }.map { $0 + "\n" }.joined()
        case ["-F", "rules"]: loaded = nat.map { $0 + "\n" }.joined()
        case ["-sr"]: return PFCommandResult(stdout: filter.map { $0 + "\n" }.joined())
        case ["-sn"]: return PFCommandResult(stdout: dropNAT ? "" : nat.map { $0 + "\n" }.joined())
        case ["-vsr"]:
            return PFCommandResult(stdout: filter.map { line in
                line + "\n" + (line.contains("label \"\(PacketFilterRenderer.canaryLabel)\"")
                    ? "  [ Evaluations: \(evaluations)  Packets: 0  Bytes: 0  States: 0 ]\n" : "")
            }.joined())
        default:
            if arguments.contains("-T"), arguments.last == "show" {
                return PFCommandResult(stdout: pfTableOutput(loaded))
            }
        }
        return PFCommandResult(stderr: PFTranscripts.preamble)
    }
}

/// M08-T19 additions: the state table, a journal probe at nat loads and the empty read-back fault.
package extension PFNATSystem {
    func seedState(_ line: String) {
        states.append(line)
    }

    var stateLines: [String] {
        states
    }

    func probeJournal(_ probe: @escaping @Sendable () -> PFTokenState) {
        journalProbe = probe
    }

    /// Whether pf is enabled and the daemon's reference is listed (M08-T19 R2).
    var pfEnabled: Bool {
        enabled
    }

    var referenceHeld: Bool {
        referenced
    }

    /// From now on the commit of an empty text fails; pfctl's commit is atomic, so the anchor keeps its text (M08-T19 R2).
    func failEmptyCommits() {
        emptyCommitFails = true
    }

    /// `-sr` fails while the anchor is empty: the read-back after an empty commit.
    func failEmptyFilterReads() {
        emptyFilterReadFails = true
    }

    /// The next `count` state reads (`-s states`) fail (M08-T19 R1).
    func failStateReads(_ count: Int) {
        stateReadFailures = count
    }

    /// Once an empty text is committed, every blocking replacement fails before its commit (M08-T19 R1).
    func failBlockingLoadsAfterEmptyCommit() {
        blockingFailsAfterEmptyCommit = true
    }

    /// From now on every `-vsr` (the canary read-back) fails, whatever the anchor holds (M08-T19b).
    func failCanaryReads() {
        canaryReadFails = true
    }

    /// While the release fault holds, the first `count` `-s References` reads after each `-X` fail: the release's own
    /// read-back (M08-T19b R1), and with a larger count the reads after it too (M08-T19d). `heal` ends it with the release
    /// fault.
    func failReferenceReadAfterRelease(_ count: Int = 1) {
        referenceReadFailsAfterRelease = count
    }

    /// One counted failure of the release's reference read-back (`-s References`), if any is left (M08-T19b R1).
    func consumeReferenceReadFailure(_ arguments: [String]) -> Bool {
        guard arguments == ["-s", "References"], referenceReadFailures > 0 else { return false }
        referenceReadFailures -= 1
        return true
    }

    /// One counted state read failure, if any is left.
    func consumeStateReadFailure() -> Bool {
        guard stateReadFailures > 0 else { return false }
        stateReadFailures -= 1
        return true
    }

    func armBlockingFailures(after text: String) {
        if text.isEmpty, blockingFailsAfterEmptyCommit {
            blockingLoadFailures = .max
        }
    }
}
