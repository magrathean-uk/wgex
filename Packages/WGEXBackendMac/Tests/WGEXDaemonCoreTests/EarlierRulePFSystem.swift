// SPDX-License-Identifier: MIT
import Foundation
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// Scripted kernel for the earlier-rule tests: the WGEX anchor, the one pf reference, and a main rule set (and anchors under
/// it) that another program can put rules in. Fixed synthetic replies only.
package actor EarlierRulePFSystem: PacketFilterSystem {
    package private(set) var calls: [[String]] = []
    package private(set) var text = ""
    package private(set) var reference: String?
    private var counter: UInt64 = 0
    private var enabled = true
    private var canarySilent = false
    private var anchorCalled = true
    private var nextToken = 99
    private var earlier = ""
    private var nat = ""
    private var anchorRules: [String: String] = [:]
    private var anchorChildren: [String: [String]] = [:]

    package init() {}

    /// Rules another program loaded ahead of `anchor "com.apple/*"` in the main rule set.
    package func inject(_ rules: String) {
        earlier = rules
    }

    package func removeInjected() {
        earlier = ""; nat = ""
    }

    package func setTranslation(_ rules: String) {
        nat = rules
    }

    package func setAnchor(_ name: String, rules: String, children: [String] = []) {
        anchorRules[name] = rules; anchorChildren[name] = children
    }

    /// An external disable of packet filtering, as another program would do.
    package func disable() {
        enabled = false
    }

    /// Another program loads its own main rule set, which no longer calls (or calls again) `anchor "com.apple/*"`.
    package func callStockAnchor(_ called: Bool) {
        anchorCalled = called
    }

    /// The canary stops counting (the packet filter no longer evaluates WGEX's rules), whatever else is true.
    package func silenceCanary(_ silent: Bool) {
        canarySilent = silent
    }

    package func probe() {
        if enabled, anchorCalled, !canarySilent {
            counter += 1
        }
    }

    package func enable(deadline: TimeInterval, beforeExec: @escaping @Sendable (Int32) throws -> Void) async throws -> PFCommandResult {
        try beforeExec(123)
        return try run(arguments: ["-E"], input: Data(), deadline: deadline)
    }

    package func run(arguments: [String], input: Data, deadline: TimeInterval) throws -> PFCommandResult {
        calls.append(arguments)
        if arguments.contains("-T"), arguments.last == "show" {
            return PFCommandResult(stdout: pfTableOutput(text))
        }
        switch arguments {
        case ["-E"]:
            let token = String(nextToken)
            enabled = true; reference = token; nextToken += 1
            return try PFCommandResult(stderr: PFTranscripts.read("enable", token: token))
        case ["-e"]: enabled = true
        case ["-X", reference ?? "-"]:
            reference = nil; enabled = false
        case ["-s", "References"]:
            return try PFCommandResult(
                stdout: PFTranscripts.references(reference.map { [.init(pid: 123, token: $0)] } ?? []), stderr: PFTranscripts.preamble,
            )
        case ["-s", "rules"]:
            return try PFCommandResult(
                stdout: earlier + (anchorCalled ? PFTranscripts.stdout("rules") : "pass all flags S/SA keep state\n"),
                stderr: PFTranscripts.preamble,
            )
        case ["-s", "nat"]: return PFCommandResult(stdout: nat, stderr: PFTranscripts.preamble)
        case ["-a", "com.apple", "-s", "Anchors", "-v"]:
            return try PFCommandResult(stdout: PFTranscripts.stdout("anchors"), stderr: PFTranscripts.preamble)
        case ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]:
            text = String(decoding: input, as: UTF8.self); counter = 0
        default: return try readback(arguments)
        }
        return PFCommandResult(stderr: PFTranscripts.preamble)
    }

    private func readback(_ arguments: [String]) throws -> PFCommandResult {
        switch arguments {
        case ["-s", "info"]: return try PFCommandResult(stdout: PFTranscripts.enabledInfo(enabled), stderr: PFTranscripts.preamble)
        case ["-a", "com.apple/wgex", "-sr"]: return PFCommandResult(stdout: text, stderr: PFTranscripts.preamble)
        case ["-a", "com.apple/wgex", "-vsr"]:
            return PFCommandResult(stdout: verbosePF(text, counter: counter), stderr: PFTranscripts.preamble)
        default: break
        }
        if arguments.count == 3, arguments[0] == "-a", arguments[2] == "-sr" {
            return PFCommandResult(stdout: anchorRules[arguments[1]] ?? "", stderr: PFTranscripts.preamble)
        }
        if arguments.count == 4, arguments[0] == "-a", arguments[2] == "-s", arguments[3] == "Anchors" {
            return PFCommandResult(stdout: (anchorChildren[arguments[1]] ?? []).map { $0 + "\n" }.joined(), stderr: PFTranscripts.preamble)
        }
        return PFCommandResult(stderr: PFTranscripts.preamble)
    }

    /// The anchors whose children were listed (`pfctl -a <name> -s Anchors`), in order.
    package var anchorsListed: [String] {
        calls.filter { $0.count == 4 && $0[0] == "-a" && $0[2] == "-s" && $0[3] == "Anchors" }.map { $0[1] }
    }

    /// The anchors whose rules were read (`pfctl -a <name> -sr`), in order.
    package var anchorsRead: [String] {
        calls.filter { $0.count == 3 && $0[0] == "-a" && $0[2] == "-sr" && $0[1] != "com.apple/wgex" }.map { $0[1] }
    }
}
