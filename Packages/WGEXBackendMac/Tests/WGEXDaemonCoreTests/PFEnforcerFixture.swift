// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

package final class PFMemoryJournal: PFTokenJournalling {
    private let value = Mutex(PFTokenState())
    package let failWrite: Bool
    private let dns = Mutex((fails: false, attempts: [[String]]()))
    package init(failWrite: Bool = false, token: String? = nil) {
        self.failWrite = failWrite
        value.withLock { $0 = PFTokenState(token: token, bootSession: try? SystemBootSession.read(), pid: 123) }
    }

    package func readState() -> PFTokenState {
        value.withLock { $0 }
    }

    /// Like the daemon journal, an ownership write leaves the translation recovery record as it is (M08-T19).
    package func writeState(_ state: PFTokenState) throws {
        guard !failWrite else { throw DaemonFailure.pfJournal }
        value.withLock {
            let natSources = $0.natSources, natInterfaces = $0.natInterfaces, emptyPending = $0.emptyPending
            let dnsDestinations = $0.dnsDestinations
            $0 = state; $0.natSources = natSources; $0.natInterfaces = natInterfaces; $0.emptyPending = emptyPending
            $0.dnsDestinations = dnsDestinations
        }
    }

    package func writeNATRecovery(sources: [String], interfaces: [String], emptyPending: Bool) throws {
        guard !failWrite else { throw DaemonFailure.pfJournal }
        value.withLock {
            $0.natSources = sources.isEmpty ? nil : sources; $0.natInterfaces = interfaces.isEmpty ? nil : interfaces
            $0.emptyPending = emptyPending ? true : nil
        }
    }

    package func writeDNSRecovery(destinations: [String]) throws {
        let fails = dns.withLock {
            if !destinations.isEmpty { $0.attempts.append(destinations) }
            return $0.fails && !destinations.isEmpty
        }
        guard !failWrite, !fails else { throw DaemonFailure.pfJournal }
        value.withLock { $0.dnsDestinations = destinations.isEmpty ? nil : destinations }
    }

    /// Fails only a write that records resolvers; ownership and translation writes go through.
    package func failDNSRecovery(_ fails: Bool) {
        dns.withLock { $0.fails = fails }
    }

    /// Every non-empty resolver record a write was asked for, committed or not.
    package var dnsRecoveryAttempts: [[String]] {
        dns.withLock { $0.attempts }
    }

    /// A previous process's system-resolver record.
    package func seedDNSRecovery(_ destinations: [String]?) {
        value.withLock { $0.dnsDestinations = destinations }
    }

    /// A previous process's recovery record.
    package func seedRecovery(sources: [String]?, emptyPending: Bool? = nil) {
        value.withLock { $0.natSources = sources; $0.emptyPending = emptyPending }
    }

    package func readToken() -> String? {
        value.withLock { $0.token }
    }
}

package actor PFScriptedSystem: PacketFilterSystem {
    package var calls: [[String]] = []
    package var loaded = ""
    package var mismatch = false
    package var missingStock = false
    /// Filter rules the main ruleset holds ahead of the stock anchor, as another program would have loaded them.
    package var earlierMainRule = ""
    package var canary: UInt64 = 0
    package var disabled = false
    package var failRelease = false
    package var timeoutLoad = false
    private var failEndpoints = false
    private var badTable = false
    private var ownedReference = true
    private var killFailures = 0
    /// The next `count` state kills (`-k`) fail.
    package func failKills(_ count: Int) {
        killFailures = count
    }

    package func failEndpointLoad() {
        failEndpoints = true
    }

    package func setTableMismatch() {
        badTable = true
    }

    package func releaseOwnedReference() {
        ownedReference = false
    }

    package func probe() {
        if !disabled {
            canary += 1
        }
    }

    package func timeOutNextLoad() {
        timeoutLoad = true
    }

    private let journal: PFMemoryJournal
    /// Every load of the anchor, with the token `journal` held then: nil before the reference is saved, and always nil for a
    /// journal the enforcer does not write.
    package struct Commit: Sendable {
        package let text: String
        package let token: String?
        /// The resolver record the journal held at that moment.
        package let dnsDestinations: [String]?
    }

    package private(set) var commits: [Commit] = []
    package init(journal: PFMemoryJournal) {
        self.journal = journal
    }

    package func setDisabled() {
        disabled = true
    }

    package func setFailRelease() {
        failRelease = true
    }

    package func setMismatch() {
        mismatch = true
    }

    package func setMissingStock() {
        missingStock = true
    }

    package func setEarlierMainRule(_ rule: String) {
        earlierMainRule = rule
    }

    package func setCanary(_ value: UInt64) {
        canary = value
    }

    package func enable(deadline: TimeInterval, beforeExec: @escaping @Sendable (Int32) throws -> Void) async throws -> PFCommandResult {
        try beforeExec(123)
        return try run(arguments: ["-E"], input: Data(), deadline: deadline)
    }

    private func scriptedResult(_ arguments: [String], input: Data) -> PFCommandResult? {
        if failEndpoints, arguments.contains("-f"), String(decoding: input, as: UTF8.self).contains("port 51820") {
            return PFCommandResult(status: 2, stderr: "pfctl: DIOCADDRULE: Device not configured")
        }
        if arguments.contains("-T"), arguments.last == "show" {
            return PFCommandResult(stdout: badTable ? "192.0.2.0/24\n" : pfTableOutput(loaded))
        }
        return nil
    }

    private func referenceResult() throws -> PFCommandResult {
        try PFCommandResult(
            stdout: PFTranscripts.references([
                .init(pid: 456, process: "pfctl", token: "12345", age: 1),
            ] + (ownedReference ? [.init(pid: 123, token: "99")] : [])),
            stderr: PFTranscripts.preamble,
        )
    }

    private func ruleResult(_ arguments: [String]) -> PFCommandResult {
        if arguments == ["-a", "com.apple/wgex", "-sr"] {
            return PFCommandResult(stdout: mismatch ? "pass quick all\n" : loaded, stderr: PFTranscripts.preamble)
        }
        if arguments == ["-a", "com.apple/wgex", "-vsr"] {
            return PFCommandResult(
                stdout: verbosePF(mismatch ? "pass quick all\n" : loaded, counter: UInt64(canary)),
                stderr: PFTranscripts.preamble,
            )
        }
        return PFCommandResult(stderr: PFTranscripts.preamble)
    }

    package func run(arguments: [String], input: Data, deadline: TimeInterval) throws -> PFCommandResult {
        calls.append(arguments)
        if let scripted = scriptedResult(arguments, input: input) {
            return scripted
        }
        if timeoutLoad, arguments.contains("-f"), !arguments.contains("-n") {
            timeoutLoad = false; throw DaemonFailure.pfDeadline
        }
        if arguments.first == "-k", killFailures > 0 {
            killFailures -= 1
            return PFCommandResult(status: 1, stderr: "pfctl: DIOCKILLSTATES: Device busy")
        }
        if arguments == ["-s", "References"] {
            return try referenceResult()
        }
        if arguments == ["-s", "info"] {
            return try PFCommandResult(stdout: PFTranscripts.enabledInfo(!disabled), stderr: PFTranscripts.preamble)
        }
        if arguments.first == "-X", failRelease {
            return PFCommandResult(status: 3, stderr: PFTranscripts.preamble)
        }
        if arguments == ["-E"] {
            return try PFCommandResult(stderr: PFTranscripts.read("enable", token: "99"))
        }
        if arguments == ["-s", "rules"] {
            return try PFCommandResult(
                stdout: missingStock ? "" : earlierMainRule + PFTranscripts.stdout("rules"),
                stderr: PFTranscripts.preamble,
            )
        }
        if arguments == ["-a", "com.apple", "-s", "Anchors", "-v"] {
            return try PFCommandResult(stdout: PFTranscripts.stdout("anchors"), stderr: PFTranscripts.preamble)
        }
        if arguments == ["-o", "none", "-a", "com.apple/wgex", "-f", "-"] {
            loaded = String(decoding: input, as: UTF8.self)
            let state = journal.readState()
            commits.append(.init(text: loaded, token: journal.readToken(), dnsDestinations: state.dnsDestinations))
        }
        return ruleResult(arguments)
    }
}

/// The scripted kernel renders its stored constant table as pfctl's one-address-per-line output.
package func pfTableOutput(_ text: String) -> String {
    guard let declaration = text.split(separator: "\n").first(where: { $0.hasPrefix("table <wgex_") }),
          let start = declaration.firstIndex(of: "{"), let end = declaration.lastIndex(of: "}") else { return "" }
    return declaration[declaration.index(after: start) ..< end].split(separator: ",")
        .map { $0.trimmingCharacters(in: .whitespaces) }.joined(separator: "\n") + "\n"
}
