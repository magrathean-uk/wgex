// SPDX-License-Identifier: MIT
import Testing
import WGEXCore
@testable import WGEXDaemonCore

/// The system-resolver passes of a connected policy, line by line and in order.
private struct ResolverGroupingTests {
    private static func context() throws -> PFContext {
        try PFContext(
            underlay: PFInterface("en0"), tunnel: PFInterface("utun7"),
            resolvers: ["192.0.2.53", "192.0.2.54", "198.51.100.53", "2001:db8::53"].map { try PFAddress($0) },
            useSystemDNS: true, consoleUID: 501,
            scopedResolvers: ["192.0.2.53%en1", "2001:db8::53", "198.51.100.53", "192.0.2.53%en0"].map { try PFResolver($0) },
        )
    }

    /// The port 53 and 853 passes that name no user.
    private static func systemPasses(_ phase: PFPhase, _ modifiers: PFModifiers) throws -> [String] {
        try PacketFilterRenderer.render(phase: phase, modifiers: modifiers, context: context())
            .split(separator: "\n").map(String.init).filter {
                $0.hasPrefix("pass out ") && ($0.contains(" port 53 ") || $0.contains(" port 853 ")) && !$0.contains(" user ")
            }
    }

    @Test(arguments: [IPv6Policy.tunnel, .blockOutside])
    func `each address keeps its interfaces in order, both transports and ports`(policy: IPv6Policy) throws {
        let modifiers = try PFModifiers(ipv6Policy: policy, ipv6Underlay: PFInterface("en5"))
        let groups: [(String, String, [String])] = [
            ("192.0.2.53", "inet", ["en0", "en1"]),
            ("192.0.2.54", "inet", []),
            ("198.51.100.53", "inet", ["en0"]),
            ("2001:db8::53", "inet6", policy == .blockOutside ? [] : ["en5"]),
        ]
        var expected: [String] = []
        for (address, family, interfaces) in groups {
            for proto in ["udp", "tcp"] {
                for port in [53, 853] {
                    let flags = proto == "tcp" ? " flags S/SA" : ""
                    let tail = "\(family) proto \(proto) from any to \(address) port \(port)\(flags) keep state"
                    expected += interfaces.map { "pass out quick on \($0) \(tail) (if-bound)" }
                    expected.append("pass out quick on utun7 \(tail)")
                }
            }
        }
        #expect(try Self.systemPasses(.connected, modifiers) == expected)
    }

    @Test(arguments: [PFPhase.connecting, .error, .lockdown])
    func `no system pass outside the connected phase`(phase: PFPhase) throws {
        #expect(try Self.systemPasses(phase, PFModifiers()).isEmpty)
    }

    @Test
    func `a sign-in window has no system resolver pass into the tunnel`() throws {
        let passes = try Self.systemPasses(.connected, PFModifiers(captiveWindow: true))
        #expect(!passes.isEmpty && passes.allSatisfy { $0.hasPrefix("pass out quick on en0 ") })
    }
}
