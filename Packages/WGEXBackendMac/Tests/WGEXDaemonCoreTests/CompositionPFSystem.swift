// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// The scripted pfctl of `DaemonCompositionPFTests`, with one fault to inject.
internal actor CompositionPFSystem: PacketFilterSystem {
    internal enum Fault: Sendable, CaseIterable { case none, readback, stockAnchor, deadCanary }
    internal var fault: Fault
    internal var canary = 1
    internal var probes = 0
    internal var loaded = ""
    internal var calls: [[String]] = []
    internal let journal: any PFTokenJournalling
    internal var tokenBeforeLoad = false
    internal var liveTokens: [String] = []
    internal var refuseCaptive = false
    internal func refuseCaptivePolicy() {
        refuseCaptive = true
    }

    internal init(fault: Fault, journal: any PFTokenJournalling) {
        self.fault = fault; self.journal = journal
        if let token = try? journal.readToken() {
            liveTokens = [token]
        }
    }

    /// Counts only while the main ruleset calls the anchor and pf evaluates its rules.
    internal func probe() {
        probes += 1
        if fault != .deadCanary, fault != .stockAnchor {
            canary += 1
        }
    }

    internal func failReadback() {
        fault = .readback
    }

    internal func restoreReadback() {
        fault = .none
    }

    internal func enable(deadline: TimeInterval, beforeExec: @escaping @Sendable (Int32) throws -> Void) async throws -> PFCommandResult {
        try beforeExec(123)
        return try run(arguments: ["-E"], input: Data(), deadline: deadline)
    }

    private func scripted(_ arguments: [String], input: Data) -> PFCommandResult? {
        if refuseCaptive, arguments.contains("-f"), String(decoding: input, as: UTF8.self).contains("port 80 user") {
            return PFCommandResult(status: 2)
        }
        if arguments.contains("-T"), arguments.last == "show" {
            return PFCommandResult(stdout: pfTableOutput(loaded))
        }
        return nil
    }

    private func referenceCommand(_ arguments: [String]) throws -> PFCommandResult? {
        switch arguments {
        case ["-E"]:
            liveTokens.append("99")
            return try PFCommandResult(stderr: PFTranscripts.read("enable", token: "99"))
        case ["-X", "99"]:
            guard let index = liveTokens.firstIndex(of: "99") else { throw DaemonFailure.pfToken }
            liveTokens.remove(at: index)
        case ["-s", "References"]: return try PFCommandResult(
                stdout: PFTranscripts.references(liveTokens.map { .init(pid: 123, token: $0) }),
                stderr: PFTranscripts.preamble,
            )
        default: return nil
        }
        return PFCommandResult(stderr: PFTranscripts.preamble)
    }

    internal func run(arguments: [String], input: Data, deadline: TimeInterval) throws -> PFCommandResult {
        calls.append(arguments)
        if let scripted = scripted(arguments, input: input) {
            return scripted
        }
        if let reference = try referenceCommand(arguments) {
            return reference
        }
        switch arguments {
        case ["-s", "rules"]:
            return try PFCommandResult(stdout: fault == .stockAnchor ? "" : PFTranscripts.stdout("rules"), stderr: PFTranscripts.preamble)
        case ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]:
            loaded = String(decoding: input, as: UTF8.self); canary = 0
            tokenBeforeLoad = try journal.readToken() == "99"
        case ["-a", "com.apple/wgex", "-sr"]:
            return PFCommandResult(stdout: fault == .readback ? "pass quick all\n" : loaded, stderr: PFTranscripts.preamble)
        case ["-a", "com.apple", "-s", "Anchors", "-v"]:
            return try PFCommandResult(stdout: PFTranscripts.stdout("anchors"), stderr: PFTranscripts.preamble)
        case ["-s", "info"]: return try PFCommandResult(stdout: PFTranscripts.enabledInfo(true), stderr: PFTranscripts.preamble)
        case ["-a", "com.apple/wgex", "-vsr"]:
            return PFCommandResult(
                stdout: verbosePF(fault == .readback ? "pass quick all\n" : loaded, counter: UInt64(canary)),
                stderr: PFTranscripts.preamble,
            )
        default: break
        }
        return PFCommandResult(stderr: PFTranscripts.preamble)
    }
}
