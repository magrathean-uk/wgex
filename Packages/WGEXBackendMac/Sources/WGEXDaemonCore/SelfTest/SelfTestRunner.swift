// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import WGEXCore
import WGEXDaemonProtocol
import WGEXPolicy

/// What a DNS probe found.
public enum SelfTestResolution: Sendable, Equatable {
    /// A well-formed reply from the server, whatever its response code (a split-DNS resolver that refuses the name still proves
    /// the round trip through the tunnel), with the A addresses it held: possibly none.
    case addresses([String])
    /// Nothing well-formed came back.
    case noAnswer
    /// The probe's own timeout ran out.
    case timedOut
}

/// What a connect or HEAD probe found.
public enum SelfTestProbeOutcome: Sendable, Equatable {
    case success, noAnswer, timedOut
    /// A TCP connect was answered with a reset: the packet went through the tunnel and came back, so the far side is
    /// reachable even though nothing listens. Never reported by the HEAD.
    case refused
}

/// The probes leave through the tunnel interface (a socket bound to its index, as the daemon's resolver sockets are); the
/// daemon runs them because UI processes hold no tunnel sockets. They never use a system proxy. Each honours `timeout` and
/// cancellation.
public protocol SelfTestProbing: Sendable {
    /// One UDP A query for `host` to `server`.
    func resolve(host: String, server: String, interfaceIndex: UInt32, timeout: Duration) async -> SelfTestResolution
    /// HTTPS `HEAD /` to `address` with TLS for `host` (certificate validated); any HTTP status line passes.
    func head(host: String, address: String, interfaceIndex: UInt32, timeout: Duration) async -> SelfTestProbeOutcome
    /// A TCP connect to `address:port`.
    func tcpConnect(address: String, port: UInt16, interfaceIndex: UInt32, timeout: Duration) async -> SelfTestProbeOutcome
    /// One small UDP datagram to the discard port of `address`, nothing awaited: it makes the peer answer with its passive
    /// keepalive, which is the only inbound traffic of an otherwise idle tunnel.
    func sendDatagram(to address: String, interfaceIndex: UInt32, timeout: Duration) async
}

/// Probes of a daemon with no network adapter: nothing answers.
public struct UnavailableSelfTestProbes: SelfTestProbing {
    public init() {}
    public func resolve(host _: String, server _: String, interfaceIndex _: UInt32, timeout _: Duration) async -> SelfTestResolution {
        .noAnswer
    }

    public func head(host _: String, address _: String, interfaceIndex _: UInt32, timeout _: Duration) async -> SelfTestProbeOutcome {
        .noAnswer
    }

    public func tcpConnect(address _: String, port _: UInt16, interfaceIndex _: UInt32, timeout _: Duration) async -> SelfTestProbeOutcome {
        .noAnswer
    }

    public func sendDatagram(to _: String, interfaceIndex _: UInt32, timeout _: Duration) async {}
}

/// One reading of the running tunnel.
public struct SelfTestSample: Sendable, Equatable {
    /// Latest handshake of any peer.
    public var lastHandshake: Date?
    /// Bytes received, all peers.
    public var rxBytes: UInt64
    public init(lastHandshake: Date?, rxBytes: UInt64) {
        self.lastHandshake = lastHandshake; self.rxBytes = rxBytes
    }
}

/// What reading the tunnel under test gave.
public enum SelfTestReading: Sendable, Equatable {
    case reading(SelfTestSample)
    /// The tunnel is there but its counters could not be read this time: the pass is skipped, never counted against it.
    case unreadable
    /// The tunnel ended (stopped, replaced, or not this launch's engine).
    case gone
}

/// Reads the tunnel under test. A reassert or a captive window of the same tunnel is still a reading.
public protocol SelfTestTunnelReading: Sendable {
    func sample() async -> SelfTestReading
}

/// What the test needs to know about the tunnel.
public struct SelfTestPlan: Sendable, Equatable {
    public var interfaceIndex: UInt32
    /// The DNS server to ask: the first of the profile's servers that lies inside `routes`, when the profile's DNS policy uses
    /// them at all. Nil otherwise (nothing is probed with DNS then).
    public var dnsServer: String?
    /// The ranges routed through the tunnel interface as installed, exclusions carved out, the canary left out: an
    /// interface-bound probe finds a route only to an address inside one of them.
    public var routes: [IPAddressRange]
    /// The host of the DNS query and the HEAD.
    public var host = "captive.apple.com"
    /// A tunnel whose peers route all IPv4 (a default route): its test must pass a HEAD through the tunnel, never keepalive
    /// growth alone. Set by the controller.
    public var fullTunnel = false
    /// The tunnel's DNS servers answer for some domains only (split DNS), and `host` need not be one of them: a reply without an
    /// address then says nothing against the tunnel. Set by the controller.
    public var splitDNS = false
    /// The tunnel interface's own addresses, which no datagram leaves the Mac for. Set by the controller.
    public var ownAddresses: [IPAddressRange] = []
    public var budget: Duration = .seconds(120)
    public var retryInterval: Duration = .seconds(5)
    /// Longest one probe may take.
    public var probeTimeout: Duration = .seconds(10)

    public init(interfaceIndex: UInt32, dnsServer: String?, routes: [IPAddressRange]) {
        self.interfaceIndex = interfaceIndex; self.dnsServer = dnsServer; self.routes = routes
    }

    /// Where the idle-tunnel datagram goes: TEST-NET-1 when the tunnel routes it, else the first IPv4 route's first host; with
    /// IPv6 routes alone, the same from those (`ipv6DatagramTarget`).
    // swiftformat:disable:next redundantInternal
    internal var datagramTarget: String? {
        let documentation = try? IPAddressRange("192.0.2.1")
        if let documentation, routes.contains(where: { $0.contains(documentation) }) { return "192.0.2.1" }
        guard let range = routes.first(where: { !$0.isIPv6 }) else { return ipv6DatagramTarget }
        let value = range.bytes.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        let hostMask = (UInt64(1) << UInt64(32 - range.prefixLength)) - 1
        let host = (value & ~hostMask) + (hostMask > 0 ? 1 : 0)
        return (0 ..< 4).map { String((host >> UInt64(8 * (3 - $0))) & 255) }.joined(separator: ".")
    }

    /// The documentation address when routed, else the first host of a route that is not one of the tunnel's own.
    private var ipv6DatagramTarget: String? {
        let documentation = try? IPAddressRange("2001:db8::1")
        if let documentation, routes.contains(where: { $0.contains(documentation) }) { return "2001:db8::1" }
        let own = Set(ownAddresses.map(\.address))
        // Link-local and multicast ranges (from fe00::/7 up) name no far host.
        for range in routes where range.isIPv6 && range.network.bytes[0] < 0xFE {
            for offset in [UInt8(1), 2, 0] {
                var bytes = range.network.bytes
                bytes[bytes.count - 1] |= offset
                guard let host = try? IPAddressRange(validatingBytes: bytes, prefixLength: bytes.count * 8),
                      range.contains(host), !own.contains(host.address) else { continue }
                return host.address
            }
        }
        return nil
    }
}

/// The self-test's ordered checks, retried every `retryInterval` until `budget` runs out (docs/design/migration.md 4.2).
/// A step that passed stays passed; the test passes when one pass of every needed step has happened. Pure logic over fakeable
/// probes and clock; it changes nothing on the system.
package struct SelfTestRunner: Sendable {
    package let plan: SelfTestPlan
    package let tunnel: any SelfTestTunnelReading
    package let probes: any SelfTestProbing
    package let clock: any DaemonClock
    /// The daemon's own resolver, outside the tunnel: used only for a full tunnel that has no DNS server of its own to ask, so the
    /// HEAD has an address. Only the lookup leaves the tunnel; the HEAD goes through it.
    package let outsideResolver: (@Sendable (String) async -> [String])?

    package init(
        plan: SelfTestPlan, tunnel: any SelfTestTunnelReading, probes: any SelfTestProbing, clock: any DaemonClock,
        outsideResolver: (@Sendable (String) async -> [String])? = nil,
    ) {
        self.plan = plan; self.tunnel = tunnel; self.probes = probes; self.clock = clock; self.outsideResolver = outsideResolver
    }

    private struct Progress {
        var handshake = SelfTestStepOutcome.notApplicable(.notAttempted)
        var dns = SelfTestStepOutcome.notApplicable(.notAttempted)
        var traffic = SelfTestStepOutcome.notApplicable(.notAttempted)
        var fallback = SelfTestStepOutcome.notApplicable(.notAttempted)
        var addresses: [String] = []
        /// Bytes received at the first reading that showed a handshake: the handshake's own bytes are already in it, so only
        /// data that follows counts as growth.
        var baselineRx: UInt64?
        var ended = false

        var done: Bool {
            handshake == .passed && (dns == .passed || dns == .notApplicable(.noDNS)) && (traffic == .passed || fallback == .passed)
        }
    }

    package func run() async -> SelfTestResult {
        let start = clock.now
        let deadline = start + plan.budget
        var progress = Progress()
        while true {
            if Task.isCancelled { break }
            await pass(&progress, deadline: deadline)
            if progress.done || progress.ended || clock.now >= deadline { break }
            do { try await clock.sleep(for: min(plan.retryInterval, deadline - clock.now)) } catch { break }
            // No pass at the deadline itself: the last real outcome of each step stands.
            if clock.now >= deadline { break }
        }
        // Never read at all: the budget ran out first.
        if progress.handshake == .notApplicable(.notAttempted) { progress.handshake = .failed(.timedOut) }
        return SelfTestResult(
            handshake: progress.handshake, dns: progress.dns, traffic: progress.traffic, fallback: progress.fallback,
            elapsedSeconds: Int((clock.now - start).components.seconds),
        )
    }

    private func pass(_ progress: inout Progress, deadline: Duration) async {
        let sample: SelfTestSample
        switch await tunnel.sample() {
        case let .reading(read): sample = read
        case .unreadable: return
        case .gone: return down(&progress)
        }
        if progress.handshake != .passed {
            guard sample.lastHandshake != nil else {
                // The engine starts a handshake only when it has something to send, and a quiet tunnel sends nothing.
                progress.handshake = .failed(.noHandshake)
                return await sendDatagram(deadline: deadline)
            }
            progress.handshake = .passed
            progress.baselineRx = sample.rxBytes
        }
        // DNS, skipped without a usable server; the received-bytes growth is then the only evidence.
        guard let server = plan.dnsServer else {
            progress.dns = .notApplicable(.noDNS)
            if plan.fullTunnel { return await fullTunnelStep(&progress, sample, deadline: deadline) }
            progress.traffic = .notApplicable(.noDNS)
            return await idleGrowthStep(&progress, sample, deadline: deadline)
        }
        guard await resolveStep(&progress, server: server, deadline: deadline) else { return }
        // Real traffic: the HEAD when a usable address is inside the tunnel's routes, otherwise the split-tunnel fallback.
        if let target = progress.addresses.first(where: { Self.isGlobalUnicastIPv4($0) && insideRoutes($0) }) {
            await headStep(&progress, target: target, deadline: deadline)
        } else if needsUsableAddress(progress) {
            // The DNS server alone answered: no evidence of web traffic. The next pass asks for the name again.
            progress.traffic = .failed(.noTraffic)
        } else {
            let reason: SelfTestSkipReason = progress.addresses.contains(where: Self.isGlobalUnicastIPv4) ? .splitTunnel : .noUsableAddress
            await splitFallbackStep(&progress, server: server, reason: reason, deadline: deadline)
        }
    }

    /// A full tunnel with no DNS server to ask: the name is resolved with the daemon's own resolver (outside the tunnel), then
    /// the HEAD goes to that address through the tunnel. Keepalive growth is never enough here. When the answers hold usable
    /// addresses but none is routed (a user exclusion carved the host's range out), the tunnel is split for this host and the
    /// documented fallback applies. Without any usable address the traffic step fails.
    private func fullTunnelStep(_ progress: inout Progress, _ sample: SelfTestSample, deadline: Duration) async {
        if progress.traffic == .passed { progress.fallback = .notApplicable(.notNeeded); return }
        if !progress.addresses.contains(where: Self.isGlobalUnicastIPv4) {
            guard let outsideResolver else { progress.traffic = .failed(.noTraffic); return }
            guard let timeout = probeTimeout(deadline) else { progress.traffic = .failed(.timedOut); return }
            progress.addresses = await bounded(timeout, otherwise: [String]()) { await outsideResolver(plan.host) }
        }
        if let target = progress.addresses.first(where: { Self.isGlobalUnicastIPv4($0) && insideRoutes($0) }) {
            return await headStep(&progress, target: target, deadline: deadline)
        }
        guard progress.addresses.contains(where: Self.isGlobalUnicastIPv4) else { progress.traffic = .failed(.noTraffic); return }
        progress.traffic = .notApplicable(.splitTunnel)
        await idleGrowthStep(&progress, sample, deadline: deadline)
    }

    /// A full tunnel must pass the HEAD, and no answer so far gave an address to send it to (none at all, or a sinkhole's).
    private func needsUsableAddress(_ progress: Progress) -> Bool {
        plan.fullTunnel && !plan.splitDNS && !progress.addresses.contains(where: Self.isGlobalUnicastIPv4)
    }

    /// The DNS query; false when the step has not passed (its outcome is recorded). A well-formed reply passes it for good; it is
    /// asked again only while a full tunnel still needs a usable address.
    private func resolveStep(_ progress: inout Progress, server: String, deadline: Duration) async -> Bool {
        let answered = progress.dns == .passed
        if answered, !needsUsableAddress(progress) { return true }
        guard let timeout = probeTimeout(deadline) else {
            if !answered { progress.dns = .failed(.timedOut) }
            return answered
        }
        let resolution = await bounded(timeout, otherwise: SelfTestResolution.timedOut) {
            await probes.resolve(host: plan.host, server: server, interfaceIndex: plan.interfaceIndex, timeout: timeout)
        }
        switch resolution {
        case let .addresses(found):
            progress.addresses = found; progress.dns = .passed
            return true
        case .noAnswer where !answered: progress.dns = .failed(.dnsNoAnswer)
        case .timedOut where !answered: progress.dns = .failed(.timedOut)
        case .noAnswer, .timedOut: break
        }
        return answered
    }

    private func headStep(_ progress: inout Progress, target: String, deadline: Duration) async {
        progress.fallback = .notApplicable(.notNeeded)
        guard progress.traffic != .passed else { return }
        guard let timeout = probeTimeout(deadline) else { progress.traffic = .failed(.timedOut); return }
        let outcome = await bounded(timeout, otherwise: SelfTestProbeOutcome.timedOut) {
            await probes.head(host: plan.host, address: target, interfaceIndex: plan.interfaceIndex, timeout: timeout)
        }
        progress.traffic = step(outcome)
    }

    /// Split tunnel (or no usable address): a TCP connect to the DNS server on port 53, then received bytes must have grown.
    /// A reset counts as reached: it came back through the tunnel, and growth decides.
    private func splitFallbackStep(
        _ progress: inout Progress, server: String, reason: SelfTestSkipReason, deadline: Duration,
    ) async {
        progress.traffic = .notApplicable(reason)
        guard progress.fallback != .passed else { return }
        guard let timeout = probeTimeout(deadline) else { progress.fallback = .failed(.timedOut); return }
        let connected = await bounded(timeout, otherwise: SelfTestProbeOutcome.timedOut) {
            await probes.tcpConnect(address: server, port: 53, interfaceIndex: plan.interfaceIndex, timeout: timeout)
        }
        guard connected == .success || connected == .refused else { progress.fallback = step(connected); return }
        // Read again after the connect, never decided on the sample taken before the probe.
        switch await tunnel.sample() {
        case let .reading(after): growth(&progress, after)
        case .unreadable: return
        case .gone: down(&progress)
        }
    }

    /// No DNS: one datagram into the tunnel (weak evidence: the peer's passive keepalive answers it within about ten seconds),
    /// then received bytes must have grown since the handshake.
    private func idleGrowthStep(_ progress: inout Progress, _ sample: SelfTestSample, deadline: Duration) async {
        guard progress.fallback != .passed else { return }
        if progress.baselineRx.map({ sample.rxBytes > $0 }) != true {
            await sendDatagram(deadline: deadline)
        }
        growth(&progress, sample)
    }

    /// One datagram into the tunnel, when it routes IPv4 at all.
    private func sendDatagram(deadline: Duration) async {
        guard let target = plan.datagramTarget, let timeout = probeTimeout(deadline) else { return }
        _ = await bounded(timeout, otherwise: ()) {
            await probes.sendDatagram(to: target, interfaceIndex: plan.interfaceIndex, timeout: timeout)
        }
    }

    /// Received bytes grew since the handshake.
    private func growth(_ progress: inout Progress, _ sample: SelfTestSample) {
        if progress.fallback == .passed { return }
        let grew = progress.baselineRx.map { sample.rxBytes > $0 } ?? false
        progress.fallback = grew ? .passed : .failed(.noTraffic)
    }

    /// The tunnel ended: the first step that had not passed is the one it ended under; what passed stays passed.
    private func down(_ progress: inout Progress) {
        progress.ended = true
        if progress.handshake != .passed {
            progress.handshake = .failed(.tunnelDown)
        } else if progress.dns != .passed, progress.dns != .notApplicable(.noDNS) {
            progress.dns = .failed(.tunnelDown)
        } else if progress.traffic != .passed, progress.fallback != .passed {
            if progress.traffic == .notApplicable(.splitTunnel) || (progress.dns == .notApplicable(.noDNS) && !plan.fullTunnel) {
                progress.fallback = .failed(.tunnelDown)
            } else {
                progress.traffic = .failed(.tunnelDown)
            }
        }
    }

    private func insideRoutes(_ address: String) -> Bool {
        guard let literal = try? IPAddressRange(address) else { return false }
        return plan.routes.contains { $0.contains(literal) }
    }

    /// An IPv4 address a HEAD can reach: not unspecified, loopback, link-local, multicast, reserved or broadcast (a sinkhole
    /// answers `0.0.0.0`).
    // swiftformat:disable:next redundantInternal
    internal static func isGlobalUnicastIPv4(_ address: String) -> Bool {
        guard let literal = try? IPAddressRange(address), !literal.isIPv6, literal.networkPrefixLength == 32 else { return false }
        let bytes = literal.bytes
        return bytes[0] != 0 && bytes[0] != 127 && bytes[0] < 224 && !(bytes[0] == 169 && bytes[1] == 254)
    }

    /// Runs `body` for at most `limit` of real time and answers `fallback` after it (see `raceAgainstLimit`).
    private func bounded<T: Sendable>(
        _ limit: Duration, otherwise fallback: T, _ body: @escaping @Sendable () async -> T,
    ) async -> T {
        await raceAgainstLimit(limit, sleep: { try await Task.sleep(for: $0) }, otherwise: fallback, body)
    }

    private func step(_ outcome: SelfTestProbeOutcome) -> SelfTestStepOutcome {
        switch outcome {
        case .success: .passed
        case .noAnswer, .refused: .failed(.noTraffic)
        case .timedOut: .failed(.timedOut)
        }
    }

    /// The time a probe may take: its own limit, cut to what is left of the budget; nil when nothing is left.
    private func probeTimeout(_ deadline: Duration) -> Duration? {
        let left = deadline - clock.now
        return left > .zero ? min(plan.probeTimeout, left) : nil
    }
}

/// Runs `body` for at most `limit` (as `sleep` measures it) and answers `fallback` after it, whether or not `body` ever
/// returns: the race is unstructured, so a body that ignores both its own timeout and cancellation is abandoned, not awaited (a
/// task group would wait for it). Cancelling the caller, or calling this when it is already cancelled, answers `fallback` at
/// once: the timer is never waited for. The self-test's probe limit is at most ten seconds of real time, so the
/// continuous-time clock of the budget and this limit cannot meaningfully disagree.
package func raceAgainstLimit<T: Sendable>(
    _ limit: Duration, sleep: @escaping @Sendable (Duration) async throws -> Void, otherwise fallback: T,
    _ body: @escaping @Sendable () async -> T,
) async -> T {
    if Task.isCancelled { return fallback }
    let tasks = Mutex<[Task<Void, Never>]>([])
    let cancelAll: @Sendable () -> Void = { tasks.withLock { $0.forEach { $0.cancel() } } }
    let value: T = await withTaskCancellationHandler {
        await withCheckedContinuation { (continuation: CheckedContinuation<T, Never>) in
            let once = ResumeOnce<T>(continuation)
            let probe = Task { _ = await once.finish(body()) }
            let timer = Task {
                try? await sleep(limit)
                _ = once.finish(fallback)
            }
            tasks.withLock { $0 = [probe, timer] }
            // Cancelled before the tasks existed: the handler had nothing to cancel.
            if Task.isCancelled { cancelAll(); _ = once.finish(fallback) }
        }
    } onCancel: { cancelAll() }
    cancelAll()
    return value
}
