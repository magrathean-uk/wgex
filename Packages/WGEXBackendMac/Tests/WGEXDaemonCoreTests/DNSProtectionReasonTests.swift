// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

private struct DNSProtectionReasonTests {
    @Test(arguments: [false, true])
    func `wire reason reflects applied DNS rather than a newly edited registration`(atomicMeasurement: Bool) async throws {
        let harness = try ControllerHarness()
        var profile = harness.profile; profile.interface.dns = []
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        _ = try await harness.start()
        _ = try await harness.registry.installProfile(harness.profile, expectedRevision: 1, connectionUID: 501)
        let next = Mutex<UInt64>(0)
        let measure: (@Sendable () async throws -> StatusMeasurement)? = if atomicMeasurement {
            { try await harness.controller.publicationMeasurement(nextSequence: { next.withLock { $0 += 1; return $0 } }) }
        } else {
            nil
        }
        let dispatcher = DaemonDispatcher(
            service: harness.controller, daemonVersion: "test", daemonBuild: 10, minimumClientBuild: 1, measureStatus: measure,
        )
        let transport = InMemoryXPCTransport(
            daemon: dispatcher,
            peer: .init(uid: 501, pid: 9, auditSessionID: 1, codeSigningVerdict: .requirementSatisfied),
        )
        try await transport.connect(callbacks: .init())
        func call(_ request: Request) async throws -> Reply {
            try await WireCodec.decode(Reply.self, from: transport.send(Envelope(body: request).encoded(), secrets: nil))
        }
        _ = try await call(.hello(clientVersion: "test", clientBuild: 10))
        guard case let .status(status) = try await call(.status) else { Issue.record("Missing status"); return }
        #expect(status.protection == .unknown)
        #expect(status.sequence > 0)
        #expect(status.measuredAt != nil && status.measuredAtContinuous != nil)
        #expect(try await call(.protectionReasons) == .protectionReasons([.dnsUnverified]))
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `adding DNS to a registration does not claim it has been applied to the running tunnel`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        var status = TunnelStatus.idle; status.protection = .protected
        let qualified = await harness.controller.qualifyStatus(status, profileID: harness.profile.id)
        #expect(qualified.status.protection == .unknown)
        #expect(qualified.reasons == [.dnsUnverified])
    }

    @Test
    func `removing DNS from a registration does not describe the running tunnel as DNS-free`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        _ = try await harness.start()
        var profile = harness.profile; profile.interface.dns = []
        _ = try await harness.registry.installProfile(profile, expectedRevision: 1, connectionUID: 501)
        let qualified = await harness.controller.qualifyStatus(harness.controller.status, profileID: profile.id)
        #expect(qualified.status.protection == .unknown)
        #expect(qualified.reasons == [.dnsUnverified])
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `active profile without DNS stays protected without an unverified reason`() async throws {
        let harness = try ControllerHarness()
        var profile = harness.profile; profile.interface.dns = []
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        _ = try await harness.start()
        let qualified = await harness.controller.qualifyStatus(harness.controller.status, profileID: profile.id)
        #expect(qualified.status.protection == .protected)
        #expect(qualified.status.protectionNote == nil)
        #expect(qualified.reasons.isEmpty)
        await harness.controller.cancelBackgroundWork()
    }

    /// System DNS installs no tunnel DNS by design, so a server the configuration lists is neither missing nor unverified.
    @Test
    func `active profile with a DNS line and System DNS stays protected and reports the system resolver's route`() async throws {
        let harness = try ControllerHarness()
        await harness.ports.setSelectedInterface("underlay-test", for: "192.0.2.53")
        var profile = harness.profile; profile.protection.dnsPolicy = .systemDefault
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        _ = try await harness.start()
        #expect(await harness.ports.dnsItems.isEmpty)
        let qualified = await harness.controller.qualifyStatus(harness.controller.status, profileID: profile.id)
        #expect(qualified.status.protection == .protected && qualified.status.protectionNote == nil)
        #expect(qualified.status.systemDNSRoute == .outsideTunnel)
        #expect(qualified.reasons.isEmpty)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `a DNS-free profile claims the tunnel only when the kernel selects the tunnel for its resolver`() async throws {
        let harness = try ControllerHarness()
        await harness.ports.setSelectedInterface("utun-test", for: "192.0.2.53")
        var profile = harness.profile; profile.interface.dns = []
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        _ = try await harness.start()
        let qualified = await harness.controller.qualifyStatus(harness.controller.status, profileID: profile.id)
        #expect(qualified.status.systemDNSRoute == .tunnel)
        await harness.controller.cancelBackgroundWork()
    }

    @Test(arguments: [false, true])
    func `a supplemental resolver on another interface counts beside one through the tunnel`(supplemental: Bool) async throws {
        let underlay = UnderlaySnapshot(
            v4: 4, v6: 6, resolvers: ["192.0.2.53"], interfaceNames: ["underlay-test"],
            supplementalResolvers: supplemental ? ["198.51.100.53%en9"] : [],
        )
        let harness = try ControllerHarness(underlay: underlay)
        await harness.ports.setSelectedInterface("utun-test", for: "192.0.2.53")
        var profile = harness.profile; profile.interface.dns = []
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        _ = try await harness.start()
        #expect(await harness.controller.status.systemDNSRoute == (supplemental ? .outsideTunnel : .tunnel))
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `planned full-tunnel routes alone make no claim`() async throws {
        let harness = try ControllerHarness()
        var profile = harness.profile; profile.interface.dns = []
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        _ = try await harness.start()
        #expect(await harness.controller.status.systemDNSRoute == nil)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `a physical host route that outranks the tunnel halves is reported outside the tunnel`() async throws {
        let harness = try ControllerHarness()
        await harness.ports.setSelectedInterface("underlay-test", for: "192.0.2.53")
        var profile = harness.profile; profile.interface.dns = []
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        _ = try await harness.start()
        #expect(await harness.controller.status.systemDNSRoute == .outsideTunnel)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `a search-only DNS line is DNS-free: no DNS configuration and the system resolver exception`() async throws {
        let harness = try ControllerHarness()
        await harness.ports.setSelectedInterface("underlay-test", for: "192.0.2.53")
        var profile = harness.profile; profile.interface.dns = []; profile.interface.searchDomains = ["corp.example"]
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        _ = try await harness.start()
        #expect(await harness.ports.dnsItems.isEmpty)
        #expect(await harness.controller.status.systemDNSRoute == .outsideTunnel)
        let modifiers = PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: ControllerHarness.underlay,
        )
        let (context, _) = try PFPolicyModel.configuredProfile(
            profile, modifiers, underlayName: "en0", consoleUID: 501, portNAT6: nil,
        )
        #expect(context.useSystemDNS)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `a LAN system resolver is reported outside the tunnel even for a full tunnel`() async throws {
        let underlay = try UnderlaySnapshot(
            v4: 4, v6: 6, resolvers: ["192.168.64.1"], interfaceNames: ["underlay-test"],
            lanSubnets: [IPAddressRange("192.168.64.0/24")],
        )
        let harness = try ControllerHarness(underlay: underlay)
        await harness.ports.setSelectedInterface("underlay-test", for: "192.168.64.1")
        var profile = harness.profile; profile.interface.dns = []
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        _ = try await harness.start()
        #expect(await harness.controller.status.systemDNSRoute == .outsideTunnel)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `a profile with configured DNS reports no system resolver route`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        _ = try await harness.start()
        #expect(await harness.controller.status.systemDNSRoute == nil)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `System DNS on a tunnel with DNS servers is protected and names the system resolver's route`() async throws {
        let harness = try ControllerHarness()
        await harness.ports.setSelectedInterface("underlay-test", for: "192.0.2.53")
        var profile = harness.profile; profile.protection.dnsPolicy = .systemDefault
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        _ = try await harness.start()
        #expect(await harness.ports.dnsItems.isEmpty)
        let qualified = await harness.controller.qualifyStatus(harness.controller.status, profileID: profile.id)
        #expect(qualified.status.protection == .protected)
        #expect(qualified.reasons.isEmpty)
        #expect(qualified.status.systemDNSRoute == .outsideTunnel)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `a DNS server outside AllowedIPs is reported outside the tunnel`() async throws {
        let harness = try ControllerHarness()
        await harness.ports.setSelectedInterface("underlay-test", for: "198.51.100.53")
        var profile = harness.profile
        profile.peers[0].allowedIPs = try [IPAddressRange("10.0.0.0/8")]
        profile.interface.dns = try [DNSServer("198.51.100.53")]
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        _ = try await harness.start()
        #expect(await harness.controller.status.systemDNSRoute == .outsideTunnel)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `a stale DNS registration drops the system resolver route claim`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        var status = TunnelStatus.idle; status.protection = .protected; status.systemDNSRoute = .tunnel
        let qualified = await harness.controller.qualifyStatus(status, profileID: harness.profile.id)
        #expect(qualified.status.systemDNSRoute == nil)
    }
}

private struct SystemDNSRoutingTests {
    private static let physical: Set<String> = ["en0", "en1"]

    private static func route(_ resolvers: [String], _ selected: [String: String]) -> SystemDNSRoute? {
        SystemDNSRouting.route(resolvers: resolvers, tunnel: "utun9", physical: physical, selected: selected)
    }

    @Test
    func `the kernel's selected interface decides each resolver`() {
        #expect(Self.route(["9.9.9.9"], ["9.9.9.9": "utun9"]) == .tunnel)
        #expect(Self.route(["9.9.9.9"], ["9.9.9.9": "en0"]) == .outsideTunnel)
        #expect(Self.route(["2001:db8::53"], ["2001:db8::53": "utun9"]) == .tunnel)
    }

    @Test
    func `no lookup, a non-physical interface or an unreadable resolver makes no claim`() {
        #expect(Self.route(["9.9.9.9"], [:]) == nil)
        #expect(Self.route(["9.9.9.9"], ["9.9.9.9": "lo0"]) == nil)
        #expect(Self.route(["9.9.9.9"], ["9.9.9.9": "utun3"]) == nil)
        #expect(Self.route(["not-an-address"], ["not-an-address": "utun9"]) == nil)
        #expect(Self.route([], [:]) == nil)
        #expect(Self.route(["9.9.9.9", "1.1.1.1"], ["9.9.9.9": "utun9"]) == nil)
    }

    @Test
    func `any resolver outside makes the answer outside the tunnel`() {
        #expect(Self.route(["9.9.9.9", "192.168.64.1"], ["9.9.9.9": "utun9", "192.168.64.1": "en0"]) == .outsideTunnel)
        #expect(Self.route(["9.9.9.9", "1.1.1.1"], ["9.9.9.9": "utun9", "1.1.1.1": "utun9"]) == .tunnel)
    }

    @Test
    func `link-local and physically scoped resolvers stay outside the tunnel`() {
        #expect(Self.route(["fe80::1%en0"], [:]) == .outsideTunnel)
        #expect(Self.route(["fe80::1"], [:]) == .outsideTunnel)
        #expect(Self.route(["169.254.1.1"], [:]) == .outsideTunnel)
        #expect(Self.route(["fe80::1%utun9"], [:]) == nil)
    }
}

/// The RTM_GET host lookup the route port sends for the claim, and the interface it reads from the reply.
private struct RouteLookupCodecTests {
    @Test
    func `the lookup asks for the destination and the selected interface`() throws {
        let request = try RouteMessageCodec.lookup(IPAddressRange("192.0.2.53"), sequence: 7, pid: 42)
        let message = try RouteMessageCodec.parse(request)
        #expect(message.type == RouteOperation.get.rawValue && message.sequence == 7 && message.pid == 42)
        #expect(Set(message.addresses.keys) == [0, 4])
        #expect(try RouteMessageCodec.address(message.addresses[0] ?? []) == IPAddressRange("192.0.2.53"))
        #expect(throws: DaemonFailure.self) { try RouteMessageCodec.lookup(IPAddressRange("192.0.2.0/24"), sequence: 1, pid: 1) }
    }

    @Test
    func `the reply's RTA_IFP names the interface`() throws {
        var bytes = try [UInt8](RouteMessageCodec.lookup(IPAddressRange("2001:db8::53"), sequence: 3, pid: 42))
        // sockaddr_dl: len 20, AF_LINK, index 9, type, nlen 5, alen 0, slen 0, "utun9".
        let link: [UInt8] = [20, 18, 9, 0, 0, 5, 0, 0] + Array("utun9".utf8) + [0, 0, 0, 0, 0, 0, 0]
        bytes.replaceSubrange((bytes.count - 20) ..< bytes.count, with: link)
        let reply = try RouteMessageCodec.parse(Data(bytes))
        #expect(RouteMessageCodec.interfaceName(reply) == "utun9")
    }
}
