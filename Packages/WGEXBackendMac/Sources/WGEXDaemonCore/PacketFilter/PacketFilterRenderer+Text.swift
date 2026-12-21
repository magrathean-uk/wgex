// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// The pf text of one rule: what `pfctl` loads, and what the read-back compares against.
extension PacketFilterRenderer {
    public static func render(_ rule: PFNATRule) -> String {
        let interface = rule.interface.name
        let family = rule.target == nil ? "inet" : "inet6", target = rule.target?.text ?? "(\(interface):0)"
        return "nat on \(interface) \(family) proto \(rule.proto.rawValue) from \(rule.source.text) port "
            + "\(portText(rule.port, rule.portEnd)) to any tag \(rule.tag) -> \(target) static-port"
    }

    public static func render(_ rule: PFRule) -> String {
        var parts = [rule.action.rawValue]
        if let direction = rule.direction {
            parts.append(direction.rawValue)
        }
        parts.append("quick")
        if let interface = rule.interface {
            parts += ["on", interface.name]
        }
        if let target = rule.routeTo {
            parts += ["route-to", "(" + ([target.name] + [rule.routeToGateway?.text].compactMap(\.self)).joined(separator: " ") + ")"]
        }
        if let target = rule.replyTo {
            parts += ["reply-to", "(" + ([target.name] + [rule.replyToGateway?.text].compactMap(\.self)).joined(separator: " ") + ")"]
        }
        if let family = rule.family {
            parts.append(family.rawValue)
        }
        if let proto = rule.proto {
            parts += ["proto", proto.rawValue]
        }
        return (parts + addresses(rule) + options(rule)).joined(separator: " ")
    }

    private static func addresses(_ rule: PFRule) -> [String] {
        if rule.source == .any, rule.destination == .any, rule.sourcePort == nil, rule.destinationPort == nil {
            return ["all"]
        }
        var parts = ["from", rule.source.text]
        if let port = rule.sourcePort {
            parts += ["port", portText(port, rule.sourcePortEnd)]
        }
        parts += ["to", rule.destination.text]
        if let port = rule.destinationPort {
            parts += ["port", portText(port, rule.destinationPortEnd)]
        }
        return parts
    }

    /// `1911`, or `6881:6889` for an inclusive range (pf's `:` operator, which pfctl prints back unchanged).
    private static func portText(_ port: UInt16, _ end: UInt16?) -> String {
        guard let end, end != port else { return String(port) }
        return "\(port):\(end)"
    }

    private static func options(_ rule: PFRule) -> [String] {
        var parts: [String] = []
        if let uid = rule.uid {
            parts += ["user", String(uid)]
        }
        if rule.label == "wgex-resolver" {
            parts += ["group", "=", String(ResolverThreadIdentity.gid)]
        }
        if let type = rule.icmpType {
            parts += [rule.proto == .icmp6 ? "icmp6-type" : "icmp-type", String(type)]
            if rule.proto == .icmp {
                parts += ["code", "4"]
            }
        }
        if rule.action == .pass, rule.keepState, rule.proto == nil || rule.proto == .tcp {
            parts += ["flags", "S/SA"]
        }
        if let tag = rule.tag {
            parts += ["tag", tag]
        }
        if let tagged = rule.tagged {
            parts += ["tagged", tagged]
        }
        if rule.action == .pass {
            parts.append(rule.keepState ? (rule.ifBound ? "keep state (if-bound)" : "keep state") : "no state")
        }
        if let label = rule.label {
            parts += ["label", "\"\(label)\""]
        }
        return parts
    }
}
