// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXEngineInterface
import WGEXPolicy

public protocol DaemonClock: HealthClock {
    var wallNow: Date { get }
    /// Shared kernel continuous seconds in production; injected clocks keep tests in one time domain.
    var continuousNow: TimeInterval { get }
    func sleep(for duration: Duration) async throws
    /// A periodic wait that may end up to `tolerance` late, so the system can combine it with other wake-ups.
    func sleep(for duration: Duration, tolerance: Duration) async throws
}

/// Host tests only: a watchdog clock that is told when an operation's deadline has won its waiter, before the expiry
/// reaches the controller. The system clock does not conform.
package protocol DaemonDeadlineObserving: DaemonClock {
    func deadlineClaimed()
}

public extension DaemonClock {
    /// Injected clocks wake exactly on time.
    func sleep(for duration: Duration, tolerance _: Duration) async throws {
        try await sleep(for: duration)
    }

    /// Uses the same kernel clock as XPC clients, rather than this controller's relative origin.
    var continuousNow: TimeInterval {
        XPCClock.continuousSeconds
    }
}

public struct ContinuousDaemonClock: DaemonClock {
    private let origin = ContinuousClock.now
    public init() {}
    public var now: Duration {
        origin.duration(to: ContinuousClock.now)
    }

    public var wallNow: Date {
        Date()
    }

    public func sleep(for duration: Duration) async throws {
        try await ContinuousClock().sleep(for: duration)
    }

    public func sleep(for duration: Duration, tolerance: Duration) async throws {
        try await ContinuousClock().sleep(for: duration, tolerance: tolerance)
    }
}

public struct UnderlaySnapshot: Sendable, Hashable {
    public let v4: UInt32?
    public let v6: UInt32?
    public let resolvers: [String]
    /// Supplemental service resolvers, scoped to their physical interfaces, for system DNS policy only.
    public let supplementalResolvers: [String]
    public let interfaceNames: [String]
    public let interfaceV4Name: String?
    public let interfaceV6Name: String?
    /// Validated networks observed on the primary services, used for explicit LAN exemptions.
    public let lanSubnets: [IPAddressRange]
    /// The same networks as the primary services report them, before the width floor: what decides that a DNS server is on
    /// the local network. Only the passes that name a whole subnet use the narrowed `lanSubnets`.
    public let localSubnets: [IPAddressRange]
    /// True only when the primary IPv6 service supplies a default router; ULA addresses alone are insufficient.
    public let ipv6DefaultRouteAvailable: Bool
    /// Router from the primary IPv4 service; used only for the blocked TEST-NET canary.
    public let ipv4Router: String?
    /// The primary IPv4 service's first address: the port translation's target, so a same-subnet renumbering is a change
    /// that re-applies the policy and kills the old translation states (M08-T19).
    public private(set) var ipv4Address: String?
    /// The primary IPv6 service's router (State:/Network/Global/IPv6), usually link-local, without its scope: the IPv6
    /// port translation's `route-to` next hop on the IPv6 underlay (M08-T20).
    public private(set) var ipv6Router: String?
    /// The primary IPv6 service's preferred global address: the NAT66 target, a literal because `(en0)` may pick a
    /// link-local or deprecated address (M08-T15 section 1, IPv6). A change re-renders the nat section (M08-T20).
    public private(set) var ipv6NATAddress: String?
    /// The physical interfaces' own addresses (global IPv4 and IPv6, never link-local), whose floating states a stricter
    /// rule set kills by source address.
    public private(set) var interfaceAddresses: [String]
    /// A missing family still binds to the available physical interface, so an attempt can fail without looping into utun.
    public var socketV4: UInt32? {
        v4 ?? v6
    }

    public var socketV6: UInt32? {
        v6 ?? v4
    }

    public init(
        v4: UInt32?, v6: UInt32?, resolvers: [String], interfaceNames: [String],
        interfaceV4Name: String? = nil, interfaceV6Name: String? = nil, lanSubnets: [IPAddressRange] = [],
        ipv6DefaultRouteAvailable: Bool? = nil, ipv4Router: String? = nil, ipv4Address: String? = nil,
        ipv6Router: String? = nil, ipv6NATAddress: String? = nil, supplementalResolvers: [String] = [],
        interfaceAddresses: [String] = [],
    ) {
        self.interfaceAddresses = Array(Set(interfaceAddresses + [ipv4Address, ipv6NATAddress].compactMap(\.self))).sorted()
        self.ipv4Router = ipv4Router; self.ipv4Address = ipv4Address
        self.ipv6Router = ipv6Router; self.ipv6NATAddress = ipv6NATAddress
        self.v4 = v4; self.v6 = v6; self.resolvers = resolvers; self.supplementalResolvers = supplementalResolvers; self
            .interfaceNames = interfaceNames
        self.interfaceV4Name = interfaceV4Name; self.interfaceV6Name = interfaceV6Name
        self.lanSubnets = Array(Set(Self.narrowed(lanSubnets.filter { $0.prefixLength > 0 }.map(\.network), router: ipv4Router))).sorted()
        localSubnets = Array(Set(lanSubnets.filter { $0.prefixLength > 0 }.map(\.network))).sorted()
        self.ipv6DefaultRouteAvailable = ipv6DefaultRouteAvailable ?? (v6 != nil)
    }

    /// The shortest prefix of an IPv4 local subnet that any pass may use. A DHCP server's mask is not trusted: a wider
    /// subnet (a hostile `128.0.0.0` reaches half the internet) is replaced by the gateway's own address, and dropped when
    /// the gateway is unknown or outside it.
    public static let widestIPv4LocalSubnet: UInt8 = 16

    private static func narrowed(_ subnets: [IPAddressRange], router: String?) -> [IPAddressRange] {
        subnets.compactMap { subnet in
            guard !subnet.isIPv6, subnet.networkPrefixLength < widestIPv4LocalSubnet else { return subnet }
            guard let router, let gateway = try? IPAddressRange(router), !gateway.isIPv6, !router.contains("/"),
                  subnet.contains(gateway) else { return nil }
            return try? IPAddressRange(validatingBytes: gateway.bytes, prefixLength: 32)
        }
    }

    /// Whether the two describe the same path: equal but for the list of interface addresses, which is recorded for the kill by
    /// source and the translation targets and is no path change by itself (an IPv6 temporary address comes and goes daily).
    public func samePath(as other: UnderlaySnapshot) -> Bool {
        var copy = self
        copy.interfaceAddresses = other.interfaceAddresses
        return copy == other
    }

    /// The same snapshot with the translation targets of `other`: the primary IPv4 address (M08-T19 R1) and the IPv6
    /// router and NAT address (M08-T20). They matter only to the port translation, so a change of nothing else is told
    /// apart and a tunnel with no listed ports handles it as on main.
    public func replacingTranslationTargets(from other: UnderlaySnapshot) -> UnderlaySnapshot {
        var next = self
        next.interfaceAddresses = other.interfaceAddresses
        next.ipv4Address = other.ipv4Address; next.ipv6Router = other.ipv6Router; next.ipv6NATAddress = other.ipv6NATAddress
        return next
    }
}

public struct PolicyModifiers: Sendable, Hashable {
    public let allowLAN: Bool
    public let captiveWindow: CaptiveWindowRecord?
    public let consoleUID: UInt32?
    public let underlay: UnderlaySnapshot
    /// The intended tunnel's excluded destinations, literal and resolved (DEC-087); empty without an intended tunnel.
    public let exclusions: [IPAddressRange]
    /// The intended tunnel's excluded local ports (DEC-126); empty without an intended tunnel.
    public let exclusionPorts: [PortExclusion]
    /// The global Lockdown is on (ADR-009). It forces every blocking phase to end in `block all`, whatever the configured
    /// tunnel's own kill switch says.
    public let lockdown: Bool
    /// The intended tunnel's ranges without a route, because a local network of this Mac holds their place.
    public let unroutedRanges: [IPAddressRange]
    public init(
        allowLAN: Bool, captiveWindow: CaptiveWindowRecord?, consoleUID: UInt32?, underlay: UnderlaySnapshot,
        exclusions: [IPAddressRange] = [], exclusionPorts: [PortExclusion] = [], lockdown: Bool = false,
        unroutedRanges: [IPAddressRange] = [],
    ) {
        self.lockdown = lockdown; self.unroutedRanges = unroutedRanges
        self.allowLAN = allowLAN; self.captiveWindow = captiveWindow; self.consoleUID = consoleUID; self.underlay = underlay
        self.exclusions = exclusions; self.exclusionPorts = exclusionPorts
    }
}

/// Daemon port for the packet filter: policies, their modifiers and pf token management.
public protocol DaemonPolicyManaging: Sendable {
    /// Applies the policy using the canonical daemon failure taxonomy.
    func apply(_ policy: PacketFilterPolicy) async throws(DaemonFailure)
    /// Reports the last loaded policy.
    func current() async -> PacketFilterPolicy
    func setModifiers(_ modifiers: PolicyModifiers) async throws
    func acquireToken(existing: String?) async throws -> String
    func releaseToken(_ token: String) async throws
    func verification() async -> PFVerificationStatus
    func verifyEvaluation() async throws
    func configureProfile(_ profile: TunnelProfile) async throws
    /// Repairs an owned enable reference; ports without repair support fail closed.
    func repairLiveness(existingToken: String?, failure: any Error) async throws -> String
    /// True when listed ports cannot be translated for unbound apps (no nat-anchor in the main ruleset, M08-T18).
    func portTranslationUnavailable() async -> Bool
    /// True when listed ports would be translated for IPv6 too, but IPv6 port exclusion is not supported yet, so their
    /// IPv6 traffic stays in the tunnel (M08-T20, DEC-189).
    func ipv6PortTranslationHeld() async -> Bool
    /// The teardown that kept the NAT record past a lockdown load has removed DNS and finished (M08-T19c): the record may
    /// shrink to the clean ledger. After a disconnect whose own shrink failed, the record shrinks here too (M08-T19d).
    func finishTeardown() async throws
    /// Whether the loaded non-connected policy really blocks traffic: false for a kill-switch-off failure state, which
    /// renders no final `block all` (the fail-safe block-all load always reports true). It has no default: the status says
    /// `blocked` on this answer, so a port or an adapter that forgets it must not compile.
    func blocksTraffic() async -> Bool
    /// Another program's rule ahead of WGEX's anchor can pass traffic (308). The rules are loaded all the same; this only says
    /// that no protection can be claimed, and it stays true until a run of the main rule set check finds nothing.
    func earlierPassRule() async -> Bool
    /// The packet filter does not evaluate WGEX's rules: the main rule set no longer calls Apple's anchors, or filtering is off.
    /// Like the earlier rule it only says what cannot be claimed, and it stays true until a clean check.
    func evaluationLost() async -> Bool
}

public extension DaemonPolicyManaging {
    /// Ports without the translation never report it missing.
    func portTranslationUnavailable() async -> Bool {
        false
    }

    /// Ports without the translation hold nothing back.
    func ipv6PortTranslationHeld() async -> Bool {
        false
    }

    /// Ports that do not read the main rule set see no earlier rule.
    func earlierPassRule() async -> Bool {
        false
    }

    /// Ports that do not read the main rule set never see it lost; their verification says what they measured.
    func evaluationLost() async -> Bool {
        false
    }

    /// Ports without the translation keep no NAT record.
    func finishTeardown() async throws {}

    /// A policy port without token-repair support cannot report repaired protection.
    func repairLiveness(existingToken _: String?, failure: any Error) async throws -> String {
        throw failure
    }
}

/// Engine creation must return the utun's identity immediately, before address configuration: name, index and this
/// process's descriptor recorded for the generation (M1-18).
public struct CreatedDaemonEngine: Sendable {
    public let engine: any EngineControlling
    public let identity: TunnelIdentity
    public init(engine: any EngineControlling, identity: TunnelIdentity) {
        self.engine = engine; self.identity = identity
    }
}

public protocol DaemonEngineCreating: Sendable {
    func create(configuration: EngineConfiguration, generation: Generation) async throws -> CreatedDaemonEngine
}

public protocol TunnelDeviceConfiguring: Sendable {
    func configure(_ identity: TunnelIdentity, addresses: [IPAddressRange], mtu: UInt16, generation: Generation) async throws
    func removeAddresses(_ identity: TunnelIdentity, generation: Generation) async throws
    /// Confirms the utun after this daemon's own configure and returns the recorded identity: a changed name or index,
    /// a closed descriptor or one reporting another name, or a missing assigned address fails closed (M1-18).
    func identity(afterConfiguring identity: TunnelIdentity) async throws -> TunnelIdentity
    /// The same confirmation plus the engine that holds the descriptor: it must exist and report the utun's name.
    func identity(afterConfiguring identity: TunnelIdentity, engine: any EngineControlling?) async throws -> TunnelIdentity
}

public extension TunnelDeviceConfiguring {
    /// A device port without a kernel identity reader has nothing further to confirm.
    func identity(afterConfiguring identity: TunnelIdentity) async throws -> TunnelIdentity {
        identity
    }

    /// A device port without a kernel identity reader holds no descriptor to confirm against an engine.
    func identity(afterConfiguring identity: TunnelIdentity, engine _: any EngineControlling?) async throws -> TunnelIdentity {
        try await self.identity(afterConfiguring: identity)
    }
}

public struct ProtectionExpectation: Sendable {
    public let resources: GenerationResources
    public let policy: PacketFilterPolicy
    public let engine: any EngineControlling
    /// The regular check of a tunnel nothing has happened to; every other check reads everything.
    public let periodic: Bool
    public init(resources: GenerationResources, policy: PacketFilterPolicy, engine: any EngineControlling, periodic: Bool = false) {
        self.resources = resources; self.policy = policy; self.engine = engine; self.periodic = periodic
    }
}

/// Checks route ownership, DNS, engine liveness and the PF class already measured by the controller.
/// Returning normally means every check succeeded; a no-op implementation must never be used in production.
public protocol ProtectionVerifying: Sendable {
    func verify(_ expectation: ProtectionExpectation) async throws
}

/// Reality adapter must compare RTF_PROTO2, ifindex AND the interface fence (InterfaceFence), not just interface names.
/// The core filters observations before removal. The adapter must recheck identities immediately before each mutation
/// to close the inspect/remove race; disappearance and foreign replacement are harmless no-ops.
public protocol DaemonRealityInspecting: Sendable {
    func inspect(_ resources: GenerationResources) async throws -> DaemonRealitySnapshot
    func removeOwned(_ resources: GenerationResources) async throws
}

/// Fault and suspension points are before each journalled operation; tests never block a real adapter.
public protocol DaemonStepObserving: Sendable {
    func before(_ step: DaemonStep, generation: Generation) async throws
}

public struct UninterruptedDaemonSteps: DaemonStepObserving {
    public init() {}
    public func before(_: DaemonStep, generation _: Generation) async throws {
        try Task.checkCancellation()
    }
}

public struct DaemonPorts: Sendable {
    public let engineFactory: any DaemonEngineCreating
    public let routes: any DaemonRouteProgramming
    public let dns: any DaemonDNSConfiguring
    public let policy: any DaemonPolicyManaging
    public let resolver: any DaemonUnderlayResolving
    public let device: any TunnelDeviceConfiguring
    public let verifier: any ProtectionVerifying
    public let reality: any DaemonRealityInspecting
    /// The self-test's probes (protocol 9). Required, so a composition cannot forget them: probes where nothing answers would
    /// fail every first connect (and roll its trial back).
    public let selfTest: any SelfTestProbing
    public init(
        engineFactory: any DaemonEngineCreating, routes: any DaemonRouteProgramming, dns: any DaemonDNSConfiguring,
        policy: any DaemonPolicyManaging, resolver: any DaemonUnderlayResolving, device: any TunnelDeviceConfiguring,
        verifier: any ProtectionVerifying, reality: any DaemonRealityInspecting, selfTest: any SelfTestProbing,
    ) {
        self.engineFactory = engineFactory; self.routes = routes; self.dns = dns; self.policy = policy
        self.resolver = resolver; self.device = device; self.verifier = verifier; self.reality = reality
        self.selfTest = selfTest
    }
}
