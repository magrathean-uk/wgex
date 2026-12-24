// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

package extension WGEXCLICore {
    /// The CLI reads the same assessment as the window and the menu bar: same standing, same words, same next action.
    static func assessment(_ status: TunnelStatus) -> StatusAssessment {
        // The status came from the daemon's own answer, so the service is responding by definition.
        var answered = status
        answered.serviceResponding = true
        return StatusAssessment(status: answered, platform: .mac)
    }

    /// The JSON fields of the assessment.
    static func assessmentFields(_ status: TunnelStatus) -> [String: Any] {
        let assessment = assessment(status)
        return [
            "standing": assessment.standing.rawValue, "stateWord": assessment.stateWord, "headline": assessment.headline,
            "nextAction": assessment.nextAction.rawValue, "exclusions": exclusionFields(status),
            "localNetworkOverlaps": status.localNetworkOverlaps,
        ]
    }

    /// The exclusions the daemon reports it does not fully apply, from the same status fields the app's Exclusions list reads.
    /// The CLI holds no profile, so it cannot list the applied ones; an exclusion absent from every list is applied.
    static func exclusionFields(_ status: TunnelStatus) -> [String: Any] {
        [
            "notApplied": status.forceAllIgnoredExclusions + status.unsupportedExclusionPorts,
            "heldToIPv4": status.unsupportedIPv6ExclusionPorts,
            "unresolved": status.unresolvedExclusions,
            "resolved": (status.resolvedExclusions ?? []).map {
                ["name": $0.name, "addresses": $0.addresses, "resolvedBy": $0.source.rawValue] as [String: Any]
            },
        ]
    }

    /// One line per non-empty group; nothing when every exclusion is applied.
    static func exclusionText(_ status: TunnelStatus) -> String {
        let groups: [(String, [String])] = [
            ("not applied", status.forceAllIgnoredExclusions + status.unsupportedExclusionPorts),
            ("held to IPv4", status.unsupportedIPv6ExclusionPorts),
            ("not resolved, stays in the tunnel", status.unresolvedExclusions),
        ]
        let resolved = (status.resolvedExclusions ?? []).map {
            "exclusion \($0.name): \($0.addresses.joined(separator: ", ")) (\($0.source == .tunnel ? "looked up through the tunnel" : "looked up on the local network"))\n"
        }
        return groups.filter { !$0.1.isEmpty }.map { "exclusions \($0.0): \($0.1.joined(separator: ", "))\n" }.joined()
            + resolved.joined()
    }

    /// The tunnel's ranges the daemon left out because the network this Mac is on uses them too; nothing without one.
    static func localNetworkText(_ status: TunnelStatus) -> String {
        guard !status.localNetworkOverlaps.isEmpty else { return "" }
        return "left out, also used by this network: \(status.localNetworkOverlaps.joined(separator: ", "))\n"
    }

    static func assessmentText(_ status: TunnelStatus) -> String {
        let assessment = assessment(status)
        return "status: \(assessment.stateWord)\nnext: \(assessment.nextAction.title) (\(command(for: assessment.nextAction)))\n"
            + exclusionText(status) + localNetworkText(status)
    }

    /// Where the app's action lives on the command line.
    static func command(for action: StatusAssessment.NextAction) -> String {
        switch action {
        case .connect, .reconnect: "wgex up <profile-id>"
        case .disconnect, .cancel: "wgex down"
        case .checkAgain: "wgex status"
        case .endCaptiveWindow: "wgex signin end"
        }
    }

    /// ADR-030 status fields; the SSID itself is never part of status.
    static func onDemandFields(_ status: OnDemandStatus?) -> Any {
        guard let status else { return NSNull() }
        var fields: [String: Any] = [
            "armedProfileID": status.armedProfileID?.uuidString ?? NSNull() as Any,
            "activated": status.activated,
            "network": status.network.rawValue,
            "evaluatedAtContinuous": status.evaluatedAtContinuous ?? NSNull() as Any,
        ]
        switch status.ssid {
        case .notRequired: fields["ssid"] = ["state": "notRequired"]
        case .known: fields["ssid"] = ["state": "known"]
        case .settling: fields["ssid"] = ["state": "settling"]
        case let .unavailable(reason): fields["ssid"] = ["state": "unavailable", "reason": reason.rawValue]
        }
        switch status.decision {
        case .connect: fields["decision"] = ["state": "connect"]
        case .disconnect: fields["decision"] = ["state": "disconnect"]
        case let .hold(reason): fields["decision"] = ["state": "hold", "reason": reason.rawValue]
        case let .paused(reason): fields["decision"] = ["state": "paused", "reason": reason.rawValue]
        case nil: fields["decision"] = NSNull()
        }
        return fields
    }

    static func onDemandText(_ status: OnDemandStatus) -> String {
        var text = "onDemand: " + (status.armedProfileID.map { "armed \($0.uuidString)" } ?? "disarmed")
        text += status.activated ? "; activated" : ""
        text += "; network " + status.network.rawValue
        switch status.decision {
        case .connect: text += "; connect"
        case .disconnect: text += "; disconnect"
        case let .hold(reason): text += "; hold (" + reason.rawValue + ")"
        case let .paused(reason): text += "; paused (" + reason.rawValue + ")"
        case nil: break
        }
        if case let .unavailable(reason) = status.ssid {
            text += "; SSID unavailable (" + reason.rawValue + ")"
        }
        return text + "\n"
    }
}
