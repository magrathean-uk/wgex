// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol

/// dnsfree review High 1 and High 2: the system-resolver exception's floating states end with the exception, the
/// resolvers are journalled for a restart, and "Block IPv6 outside the tunnel" keeps IPv6 system DNS off the link.
private struct SystemDNSStateTests {
    private static let resolver = "192.168.20.1"
    private static let kill = ["-k", "0.0.0.0/0", "-k", resolver]

    /// A rendered system-resolver pass (no uid) on `interface` to `address`.
    private static func passes(_ text: String, on interface: String, proto: String = "udp", to address: String, port: Int = 53) -> Bool {
        text.split(separator: "\n").contains {
            $0.hasPrefix("pass out quick on \(interface) ") && $0.contains("proto \(proto) ")
                && $0.contains("to \(address) port \(port) ") && !$0.contains(" user ")
        }
    }

    private func make(_ journal: PFMemoryJournal, _ system: PFScriptedSystem) throws -> PolicyEnforcer {
        try PolicyEnforcer(
            runner: PFCtl(system: system), journal: journal,
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
        )
    }

    private func underlay(_ resolvers: [String]) -> PolicyModifiers {
        PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501,
            underlay: UnderlaySnapshot(v4: 4, v6: 6, resolvers: resolvers, interfaceNames: ["en0"], interfaceV6Name: "en0"),
        )
    }

    private func dnsFree(ipv6Policy: IPv6Policy = .blockOutside) throws -> TunnelProfile {
        var profile = try ControllerHarness.makeProfile()
        profile.interface.dns = []; profile.protection.ipv6Policy = ipv6Policy
        if ipv6Policy == .tunnel {
            // A full IPv4-only tunnel blocks IPv6 whatever it stores (owner decision 20 Dec 2026), so `.tunnel` needs a tunnel
            // that carries IPv6 to mean "IPv6 stays in the tunnel".
            try profile.interface.addresses.append(IPAddressRange("fd00::2/128"))
            try profile.peers[0].allowedIPs.append(IPAddressRange("::/0"))
        }
        return profile
    }

    /// Connects a DNS-free profile with the system resolvers given; returns the enforcer.
    private func connectDNSFree(
        _ journal: PFMemoryJournal, _ system: PFScriptedSystem, resolvers: [String] = [resolver],
    ) async throws -> PolicyEnforcer {
        let enforcer = try make(journal, system)
        try await enforcer.configureProfile(dnsFree())
        try await enforcer.setModifiers(underlay(resolvers))
        try await enforcer.apply(.connecting(resolvers: [], endpoints: []))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        #expect(await Self.passes(system.loaded, on: "en0", to: Self.resolver))
        #expect(journal.readState().dnsDestinations == resolvers)
        return enforcer
    }

    @Test
    func `switching to a profile with configured DNS kills the resolver states after the new rules load`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try await connectDNSFree(journal, system)
        #expect(await !system.calls.contains(Self.kill))
        try await enforcer.configureProfile(ControllerHarness.makeProfile())
        try await enforcer.setModifiers(underlay([Self.resolver]))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        let calls = await system.calls
        let load = try #require(calls.lastIndex(of: ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]))
        let kill = try #require(calls.firstIndex(of: Self.kill))
        // No interface filter: pf binds these states floating, which an interface flush misses.
        #expect(kill > load)
        #expect(await !Self.passes(system.loaded, on: "en0", to: Self.resolver, port: 853))
        #expect(journal.readState().dnsDestinations == nil)
    }

    @Test(arguments: [PacketFilterPolicy.lockdown, .error, .disconnecting, .disconnected])
    func `leaving the connected exception kills the resolver states`(policy: PacketFilterPolicy) async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try await connectDNSFree(journal, system)
        try await enforcer.apply(policy)
        #expect(await system.calls.filter { $0 == Self.kill }.count == 1)
        #expect(journal.readState().dnsDestinations == nil)
    }

    @Test
    func `a resolver change kills only the withdrawn resolver and a re-apply kills nothing`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try await connectDNSFree(journal, system, resolvers: [Self.resolver, "192.168.20.2"])
        try await enforcer.setModifiers(underlay(["192.168.20.2"]))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        #expect(await system.calls.filter { $0.first == "-k" } == [Self.kill])
        #expect(journal.readState().dnsDestinations == ["192.168.20.2"])
        try await enforcer.setModifiers(underlay(["192.168.20.2"]))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        #expect(await system.calls.filter { $0.first == "-k" } == [Self.kill])
    }

    @Test
    func `a restart kills the journalled resolver states after its blocking replacement`() async throws {
        let journal = PFMemoryJournal(token: "99"), system = PFScriptedSystem(journal: journal)
        journal.seedDNSRecovery([Self.resolver])
        let enforcer = try make(journal, system)
        try await enforcer.apply(.lockdown)
        let calls = await system.calls
        let blocking = try #require(calls.firstIndex(of: ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]))
        let kill = try #require(calls.firstIndex(of: Self.kill))
        #expect(kill > blocking)
        #expect(journal.readState().dnsDestinations == nil)
    }

    @Test
    func `a kill that keeps failing fails the apply, keeps the record and the blocking load retries it`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try await connectDNSFree(journal, system)
        await system.failKills(PolicyEnforcer.stateKillAttempts)
        await #expect(throws: DaemonFailure.self) { try await enforcer.apply(.lockdown) }
        // The fail-closed path loaded the blocking text and its own kill succeeded.
        #expect(await system.calls.filter { $0 == Self.kill }.count == PolicyEnforcer.stateKillAttempts + 1)
        #expect(await system.loaded.contains("block drop quick all"))
        #expect(journal.readState().dnsDestinations == nil)
    }

    @Test
    func `the resolver record is durable before the load that installs the exception`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: journal)
        let enforcer = try make(journal, system)
        try await enforcer.configureProfile(dnsFree())
        try await enforcer.setModifiers(underlay([Self.resolver]))
        journal.failDNSRecovery(true)
        await #expect(throws: DaemonFailure.self) { try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: [])) }
        #expect(journal.dnsRecoveryAttempts.contains([Self.resolver]), "the apply reached the resolver write")
        let refused = await system.commits
        #expect(!refused.contains { Self.passes($0.text, on: "en0", to: Self.resolver) })

        journal.failDNSRecovery(false)
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        let commits = await system.commits
        let first = try #require(commits.first { Self.passes($0.text, on: "en0", to: Self.resolver) })
        #expect(first.dnsDestinations == [Self.resolver])
    }

    @Test(arguments: [IPv6Policy.blockOutside, .tunnel, .allowOutside])
    func `blocking IPv6 outside the tunnel renders no IPv6 system resolver pass on the link`(policy: IPv6Policy) async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal, system)
        let ipv6 = "2001:db8:20::1"
        try await enforcer.configureProfile(dnsFree(ipv6Policy: policy))
        try await enforcer.setModifiers(underlay([Self.resolver, ipv6]))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        let text = await system.loaded
        let blocked = policy == .blockOutside
        for proto in ["udp", "tcp"] {
            for port in [53, 853] {
                #expect(Self.passes(text, on: "en0", proto: proto, to: ipv6, port: port) != blocked)
                #expect(Self.passes(text, on: "utun7", proto: proto, to: ipv6, port: port))
                #expect(Self.passes(text, on: "en0", proto: proto, to: Self.resolver, port: port))
            }
        }
        #expect(journal.readState().dnsDestinations == (blocked ? [Self.resolver] : [ipv6, Self.resolver].sorted()))
    }

    /// System DNS and Split DNS leave some or all names to the network's resolver, whatever servers the profile lists.
    @Test(arguments: [DNSPolicy.systemDefault, .split(["corp.example"]), .tunnelAll], [false, true])
    func `the DNS policy decides whether the system resolvers pass on the link`(policy: DNSPolicy, killSwitch: Bool) async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal, system)
        var profile = try ControllerHarness.makeProfile(killSwitch: killSwitch)
        profile.protection.dnsPolicy = policy
        try await enforcer.configureProfile(profile)
        try await enforcer.setModifiers(underlay([Self.resolver]))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        let text = await system.loaded, asksSystem = policy != .tunnelAll
        for proto in ["udp", "tcp"] {
            for port in [53, 853] {
                #expect(Self.passes(text, on: "en0", proto: proto, to: Self.resolver, port: port) == asksSystem)
            }
            #expect(Self.passes(text, on: "utun7", proto: proto, to: "10.77.0.1"))
        }
        #expect(journal.readState().dnsDestinations == (asksSystem ? [Self.resolver] : nil))
    }

    /// A split tunnel whose DNS server AllowedIPs do not carry: the server is reached outside the tunnel, and nothing else on
    /// port 53 is. An IPv6 server stays closed while IPv6 outside the tunnel is blocked.
    @Test(arguments: [IPv6Policy.tunnel, .blockOutside])
    func `a DNS server outside AllowedIPs passes on the link`(ipv6Policy: IPv6Policy) async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal, system)
        let server = "198.51.100.53", ipv6 = "2001:db8:53::53"
        var profile = try ControllerHarness.makeProfile()
        profile.protection.ipv6Policy = ipv6Policy
        profile.peers[0].allowedIPs = try [IPAddressRange("10.0.0.0/8")]
        profile.interface.dns = try [DNSServer("10.77.0.1"), DNSServer(server), DNSServer(ipv6)]
        try await enforcer.configureProfile(profile)
        try await enforcer.setModifiers(underlay([Self.resolver]))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        let text = await system.loaded, reachesIPv6 = ipv6Policy == .tunnel
        #expect(Self.passes(text, on: "en0", to: server) && Self.passes(text, on: "en0", proto: "tcp", to: server))
        #expect(Self.passes(text, on: "en0", to: ipv6) == reachesIPv6)
        #expect(!Self.passes(text, on: "en0", to: "10.77.0.1") && !Self.passes(text, on: "en0", to: Self.resolver))
        #expect(text.split(separator: "\n").first?.contains(server) == false)
        #expect(journal.readState().dnsDestinations == (reachesIPv6 ? [server, ipv6].sorted() : [server]))
        try await enforcer.apply(.lockdown)
        #expect(await !Self.passes(system.loaded, on: "en0", to: server))
        #expect(await system.calls.contains(["-k", "0.0.0.0/0", "-k", server]))
    }
}

private extension SystemDNSStateTests {
    @Test(arguments: [DNSPolicy.systemDefault, .split(["corp.example"]), .tunnelAll], [false, true])
    func `a LAN DNS server of the profile passes only when the tunnel installs it`(policy: DNSPolicy, killSwitch: Bool) async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal, system)
        let router = "192.0.2.1", listed = "192.0.2.53"
        var profile = try ControllerHarness.makeProfile(killSwitch: killSwitch)
        profile.peers[0].allowedIPs = try [IPAddressRange("10.0.0.0/8")]
        profile.interface.dns = try [DNSServer(listed)]
        profile.protection.dnsPolicy = policy
        try await enforcer.configureProfile(profile)
        try await enforcer.setModifiers(PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501,
            underlay: UnderlaySnapshot(
                v4: 4, v6: nil, resolvers: [router], interfaceNames: ["en0"], lanSubnets: [IPAddressRange("192.0.2.0/24")],
            ),
        ))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        let installs = policy != .systemDefault
        if killSwitch || !installs {
            #expect(await Self.passes(system.loaded, on: "en0", to: listed) == installs)
        }
        #expect((journal.readState().dnsDestinations?.contains(listed) ?? false) == installs)
    }

    @Test
    func `moving the same resolver to another interface kills its floating states`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try await connectDNSFree(journal, system)
        let moved = PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501,
            underlay: UnderlaySnapshot(v4: 7, v6: nil, resolvers: [Self.resolver], interfaceNames: ["en1"], interfaceV4Name: "en1"),
        )
        try await enforcer.setModifiers(moved)
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        #expect(await Self.passes(system.loaded, on: "en1", to: Self.resolver))
        #expect(await system.calls.filter { $0 == Self.kill }.count == 1)
        #expect(journal.readState().dnsDestinations == [Self.resolver])
    }

    @Test
    func `a scoped IPv6 system resolver renders on its scoped interface`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal, system)
        try await enforcer.configureProfile(dnsFree(ipv6Policy: .tunnel))
        try await enforcer.setModifiers(underlay(["fe80::1%en1"]))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        #expect(await Self.passes(system.loaded, on: "en1", to: "fe80::1"))
        #expect(await !system.loaded.contains("fe80::1%en1"))
        #expect(journal.readState().dnsDestinations == ["fe80::1"])
    }

    @Test
    func `a scoped resolver on the primary is not copied to a different IPv6 underlay`() throws {
        let context = try PFContext(
            underlay: PFInterface("en0"), tunnel: PFInterface("utun7"),
            resolvers: [PFAddress("fe80::1")], useSystemDNS: true, consoleUID: 501,
            scopedResolvers: [PFResolver("fe80::1%en0")],
        )
        let modifiers = try PFModifiers(ipv6Policy: .tunnel, ipv6Underlay: PFInterface("en1"))
        let rules = try PacketFilterRenderer.rules(phase: .connected, modifiers: modifiers, context: context)
        let matching = rules.filter { $0.action == .pass && $0.destination == .literal("fe80::1") && $0.destinationPort == 853 }
        #expect(matching.contains { $0.interface?.name == "en0" })
        #expect(!matching.contains { $0.interface?.name == "en1" })
    }

    @Test
    func `secondary service DNS includes supplemental resolvers and preserves interface`() {
        let fields: [String: Any] = ["ServerAddresses": ["10.0.0.53", "fe80::1%en2"], "SupplementalMatchDomains": ["corp.example"]]
        #expect(UnderlayMonitorModel.resolverAddresses(fields, primary: false, interface: "en2") == ["10.0.0.53%en2", "fe80::1%en2"])
        #expect(UnderlayMonitorModel.resolverAddresses(["ServerAddresses": ["10.0.0.53"]], primary: false, interface: "en2").isEmpty)
        #expect(UnderlayMonitorModel.resolverAddresses(fields, primary: true, interface: "en2") == ["10.0.0.53", "fe80::1%en2"])
    }

    @Test(arguments: [false, true])
    func `scoped and supplemental resolvers allow both profile types to connect`(dnsFree: Bool) async throws {
        let system = PFNATSystem()
        let engine = FakeEngineResolver(response: Data(#"{"a":["192.0.2.1"],"aaaa":[],"ttl":60}"#.utf8))
        let resolver = UnderlayResolver(engine: engine)
        let underlay = UnderlaySnapshot(
            v4: 4, v6: 6, resolvers: ["192.168.1.1", "fe80::1%en0"], interfaceNames: ["en0"],
            interfaceV4Name: "en0", interfaceV6Name: "en0", supplementalResolvers: ["10.0.0.53%en2"],
        )
        let h = try ControllerHarness(policyFactory: { journal in
            try PolicyEnforcer(
                runner: PFCtl(system: system), journal: DaemonPFTokenJournal(journal: journal),
                context: PFContext(underlay: PFInterface("en0"), consoleUID: 501), canaryProbe: { await system.probe() },
            )
        }, underlay: underlay, portsTransform: { ports in
            DaemonPorts(
                engineFactory: ports.engineFactory, routes: ports.routes, dns: ports.dns, policy: ports.policy,
                resolver: resolver, device: ports.device, verifier: PortNATStopTests.EngineVerifier(), reality: ports.reality,
                selfTest: UnavailableSelfTestProbes(),
            )
        })
        await h.ports.setInterfaceName("utun4")
        var profile = h.profile
        if dnsFree {
            profile.interface.dns = []; profile.protection.ipv6Policy = .tunnel
            try profile.interface.addresses.append(IPAddressRange("fd77::2/64"))
            try profile.peers[0].allowedIPs.append(IPAddressRange("::/0"))
        }
        try await h.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        _ = try await h.start()
        #expect(await h.controller.status.protection == .protected)
        #expect(await engine.queries.first?.resolvers == ["192.168.1.1", "fe80::1"])
        let rules = await system.loaded
        #expect(Self.passes(rules, on: "en2", to: "10.0.0.53") == dnsFree)
        #expect(Self.passes(rules, on: "en0", to: "fe80::1") == dnsFree)
    }

    @Test
    func `the destination kill names no interface and covers both families`() throws {
        let kill = try PFCtl.StateKill.destinations([PFAddress("2001:db8::53"), PFAddress("192.0.2.53")])
        #expect(kill.arguments == [["-k", "0.0.0.0/0", "-k", "192.0.2.53"], ["-k", "::/0", "-k", "2001:db8::53"]])
    }
}
