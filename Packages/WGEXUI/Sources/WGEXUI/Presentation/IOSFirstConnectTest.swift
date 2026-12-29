// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXCore

/// Why a self-test step failed. The same causes as the Mac test (`SelfTestFailure`), so both platforms say the same thing.
public nonisolated enum IOSSelfTestFailure: String, Sendable, Equatable, CaseIterable {
    case noHandshake, dnsNoAnswer, noTraffic, timedOut, tunnelDown
}

/// Why a step was not run, so the screen can say which evidence was used.
public nonisolated enum IOSSelfTestSkip: String, Sendable, Equatable, CaseIterable {
    /// The tunnel has no DNS server inside its routes; a server outside them is reached without the tunnel.
    case noDNS
    /// The tunnel does not route the test host (a split tunnel or an exclusion), so a request to it would not go through it.
    case splitTunnel
    /// Another step gave the evidence.
    case notNeeded
}

/// One step's state while the test runs.
public nonisolated enum IOSSelfTestStepState: Sendable, Equatable {
    case pending, passed
    case failed(IOSSelfTestFailure)
    case skipped(IOSSelfTestSkip)

    internal var isFailure: Bool { if case .failed = self { true } else { false } }
}

/// Where the test stands: what the screen shows and what decides the end.
public nonisolated struct IOSSelfTestProgress: Sendable, Equatable {
    public var handshake = IOSSelfTestStepState.pending
    public var dns = IOSSelfTestStepState.pending
    /// A small HTTPS request through the tunnel; only a full tunnel can make it.
    public var traffic = IOSSelfTestStepState.pending
    /// Split tunnel: data received from the server since the handshake, the weaker evidence the Mac test also uses.
    public var fallback = IOSSelfTestStepState.pending
    public var elapsedSeconds = 0

    public init() {}

    /// Every needed step has passed.
    public var isDone: Bool {
        handshake == .passed && (dns == .passed || dns == .skipped(.noDNS)) && (traffic == .passed || fallback == .passed)
    }

    /// The step that failed first, in the order the test runs them.
    public var firstFailure: IOSSelfTestFailure? {
        for step in [handshake, dns, traffic, fallback] {
            if case let .failed(cause) = step { return cause }
        }
        return nil
    }
}

/// How the test ended. An interruption judges nothing.
public nonisolated enum IOSSelfTestResult: Sendable, Equatable {
    case passed
    case failed(IOSSelfTestFailure, IOSSelfTestProgress)
    /// The task was cancelled (the app left the foreground, the tunnel was turned off by the person): the tunnel is neither
    /// proven nor failed, and the test starts again later.
    case interrupted
}

/// What stays on screen after a failed test, until dismissed.
public nonisolated struct IOSSelfTestFailureNotice: Sendable, Equatable {
    /// The tunnel that failed; its page shows the notice.
    public var profileID: UUID
    public var failure: IOSSelfTestFailure
    /// Whether WGEX stopped its tunnel. If stopping failed the notice says to turn it off in Settings.
    public var disconnected: Bool
    public init(profileID: UUID, failure: IOSSelfTestFailure, disconnected: Bool) {
        self.profileID = profileID; self.failure = failure; self.disconnected = disconnected
    }
}

/// What the owner does with a result. Nothing is ever left half-judged: a pass is recorded, a failure stops the tunnel,
/// and an interruption records nothing so the same test runs again.
public nonisolated enum IOSSelfTestVerdict: Sendable, Equatable {
    case recordPass
    case disconnectAndWarn(IOSSelfTestFailure)
    case leaveForLater

    public init(_ result: IOSSelfTestResult) {
        switch result {
        case .passed: self = .recordPass
        case let .failed(cause, _): self = .disconnectAndWarn(cause)
        case .interrupted: self = .leaveForLater
        }
    }
}

/// What the test needs to know about the tunnel under test.
public nonisolated struct IOSSelfTestPlan: Sendable, Equatable {
    /// The first of the profile's DNS servers inside the routes the tunnel installs; nil when there is none.
    public var dnsServer: String?
    /// The peers route all IPv4 traffic, as one default or in parts: the HTTPS request must pass, keepalive growth is never
    /// enough.
    public var fullTunnel: Bool
    /// Where the datagram goes that makes a quiet tunnel handshake and its peer answer; nil when nothing is routed.
    public var nudgeTarget: String?
    /// The IPv4 routes the tunnel installs, less the exclusions; the web request goes only to an address inside them.
    public var routes: [IPAddressRange]
    /// When this connection began. A handshake older than this is not proof of this connection.
    public var connectionStart: Date
    /// The same host as the Mac test: macOS and iOS already contact it for captive-portal detection.
    public var host = "captive.apple.com"
    public var budget: Duration = .seconds(120)
    public var retryInterval: Duration = .seconds(5)
    public var probeTimeout: Duration = .seconds(10)

    public init(dnsServer: String?, fullTunnel: Bool, nudgeTarget: String?, connectionStart: Date, routes: [IPAddressRange] = [.allIPv4]) {
        self.dnsServer = dnsServer; self.fullTunnel = fullTunnel; self.nudgeTarget = nudgeTarget
        self.connectionStart = connectionStart; self.routes = routes
    }

    /// Reads the plan off a profile. A DNS server counts only when the profile's DNS policy uses the tunnel's servers and the
    /// server lies inside a peer's routes; when in doubt the DNS step is skipped, never failed.
    public init(profile: TunnelProfile, connectionStart: Date) {
        // A family counts only when the interface has an address of its own in it: nothing answers a placeholder address.
        let addresses = profile.interface.addresses
        let allowed = addresses.isEmpty || addresses.contains { !$0.isIPv6 }
            ? profile.peers.flatMap(\.allowedIPs).filter { !$0.isIPv6 } : []
        let allowed6 = addresses.contains(where: \.isIPv6) ? profile.peers.flatMap(\.allowedIPs).filter(\.isIPv6) : []
        // Force all traffic makes the system ignore exclusions.
        let exclusions = profile.protection.effectiveIOS.includeAllNetworks ? TunnelExclusions.empty : profile.exclusions
        let routes = TunnelExclusions.carve(allowed, excluding: exclusions.ranges)
        let routes6 = TunnelExclusions.carve(allowed6, excluding: exclusions.ranges)
        var server: String?
        if profile.protection.dnsPolicy != .systemDefault {
            server = profile.interface.dns.map(\.address).first { address in
                (address.isIPv6 ? routes6 : routes).contains { $0.contains(address) }
            }?.address
        }
        // A full tunnel may be written in parts (0.0.0.0/1 and 128.0.0.0/1), so the joined ranges decide.
        let full = IPAddressRange.merged(allowed).contains(.allIPv4)
        // A datagram to one of this device's own addresses never leaves it.
        let own = Set(addresses.map(\.address))
        let nudge = ["192.0.2.1", "2001:db8::1"].first { documentation in
            guard !own.contains(documentation), let address = try? IPAddressRange(documentation) else { return false }
            return (routes + routes6).contains { $0.contains(address) }
        } ?? Self.firstHost(in: routes + routes6, own: own)
        self.init(dnsServer: server, fullTunnel: full, nudgeTarget: nudge, connectionStart: connectionStart, routes: routes)
        // The provider resolves an excluded name to addresses this plan does not know.
        if exclusions.hostNames.contains(host) { fullTunnel = false }
    }

    /// The first host of the first range that has one besides this device's own addresses, which never leave the device.
    private static func firstHost(in ranges: [IPAddressRange], own: Set<String>) -> String? {
        for range in ranges {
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

public nonisolated struct IOSSelfTestSample: Sendable, Equatable {
    public var lastHandshake: Date?
    public var rxBytes: UInt64
    public init(lastHandshake: Date?, rxBytes: UInt64) {
        self.lastHandshake = lastHandshake; self.rxBytes = rxBytes
    }
}

public nonisolated enum IOSSelfTestReading: Sendable, Equatable {
    case reading(IOSSelfTestSample)
    /// The provider did not answer this time: the pass is skipped, never counted against the tunnel.
    case unreadable
    /// The tunnel ended while the test ran.
    case gone
}

/// Reads the tunnel under test through a provider message.
public nonisolated protocol IOSSelfTestTunnel: Sendable {
    func sample() async -> IOSSelfTestReading
}

public nonisolated enum IOSSelfTestProbeOutcome: Sendable, Equatable {
    case success, noAnswer, timedOut
}

/// The network probes. Each honours its `timeout` and cancellation. No interface is chosen: the runner picks addresses inside
/// the tunnel's routes.
public nonisolated protocol IOSSelfTestProbing: Sendable {
    /// One UDP A query for `host` to `server`; any well-formed reply proves the round trip.
    func resolve(host: String, server: String, timeout: Duration) async -> IOSSelfTestProbeOutcome
    /// The IPv4 addresses of `host` from the system's resolver; empty when there is no answer.
    func addresses(host: String, timeout: Duration) async -> [String]
    /// HTTPS `HEAD /` to `address`, certificate validated for `host`, no system proxy; any HTTP status line passes.
    func head(host: String, address: String, timeout: Duration) async -> IOSSelfTestProbeOutcome
    /// One small datagram to `address`, nothing awaited, so an idle tunnel's peer answers with its keepalive.
    func nudge(address: String) async
}

public nonisolated protocol IOSSelfTestClock: Sendable {
    var now: Duration { get }
    func sleep(for duration: Duration) async throws
}

/// The ordered checks, retried every `retryInterval` until `budget` runs out (docs/design/migration.md 4.2 and 4.6). A step
/// that passed stays passed. It changes nothing on the system; the owner acts on the result.
public nonisolated struct IOSSelfTestRunner: Sendable {
    public let plan: IOSSelfTestPlan
    public let tunnel: any IOSSelfTestTunnel
    public let probes: any IOSSelfTestProbing
    public let clock: any IOSSelfTestClock

    public init(plan: IOSSelfTestPlan, tunnel: any IOSSelfTestTunnel, probes: any IOSSelfTestProbing, clock: any IOSSelfTestClock) {
        self.plan = plan; self.tunnel = tunnel; self.probes = probes; self.clock = clock
    }

    private struct State {
        var progress = IOSSelfTestProgress()
        var baselineRx: UInt64?
        var ended = false
    }

    /// Runs until it passes, fails or `budget` is spent; `report` sees every change, for the visible progress.
    public func run(report: @Sendable (IOSSelfTestProgress) async -> Void) async -> IOSSelfTestResult {
        let start = clock.now
        let deadline = start + plan.budget
        var state = State()
        while true {
            if Task.isCancelled { return .interrupted }
            await pass(&state, deadline: deadline)
            state.progress.elapsedSeconds = Int((clock.now - start).components.seconds)
            await report(state.progress)
            if Task.isCancelled { return .interrupted }
            if state.progress.isDone { return .passed }
            if state.ended || clock.now >= deadline { break }
            do { try await clock.sleep(for: min(plan.retryInterval, deadline - clock.now)) } catch { return .interrupted }
            if clock.now >= deadline { break }
        }
        let progress = state.progress
        return .failed(progress.firstFailure ?? .timedOut, progress)
    }

    private func pass(_ state: inout State, deadline: Duration) async {
        let sample: IOSSelfTestSample
        switch await tunnel.sample() {
        case let .reading(read): sample = read
        case .unreadable: return
        case .gone: return down(&state)
        }
        if state.progress.handshake != .passed {
            guard let handshake = sample.lastHandshake, handshake > plan.connectionStart else {
                state.progress.handshake = .failed(.noHandshake)
                // The engine starts a handshake only when it has something to send, and a quiet tunnel sends nothing.
                if let target = plan.nudgeTarget { await probes.nudge(address: target) }
                return
            }
            state.progress.handshake = .passed
            state.baselineRx = sample.rxBytes
        }
        guard await dnsStep(&state, deadline: deadline) else { return }
        if plan.fullTunnel {
            await headStep(&state, sample, deadline: deadline)
        } else {
            state.progress.traffic = .skipped(.splitTunnel)
            await growthStep(&state, sample, deadline: deadline)
        }
    }

    /// False when the step has not passed (its state is recorded).
    private func dnsStep(_ state: inout State, deadline: Duration) async -> Bool {
        if state.progress.dns == .passed || state.progress.dns == .skipped(.noDNS) { return true }
        guard let server = plan.dnsServer else {
            state.progress.dns = .skipped(.noDNS)
            return true
        }
        guard let timeout = probeTimeout(deadline) else { state.progress.dns = .failed(.timedOut); return false }
        switch await probes.resolve(host: plan.host, server: server, timeout: timeout) {
        case .success: state.progress.dns = .passed
        case .noAnswer: state.progress.dns = .failed(.dnsNoAnswer)
        case .timedOut: state.progress.dns = .failed(.timedOut)
        }
        return state.progress.dns == .passed
    }

    /// The request goes over IPv4 to an address the tunnel routes, and counts only when the tunnel received data meanwhile. A
    /// host the tunnel does not route is treated like one outside a split tunnel.
    private func headStep(_ state: inout State, _ sample: IOSSelfTestSample, deadline: Duration) async {
        guard state.progress.traffic != .passed else { return }
        guard let lookup = probeTimeout(deadline) else { state.progress.traffic = .failed(.timedOut); return }
        let addresses = await probes.addresses(host: plan.host, timeout: lookup)
        let routed = addresses.first(where: isRouted)
        if routed == nil, !addresses.isEmpty {
            state.progress.traffic = .skipped(.splitTunnel)
            await growthStep(&state, sample, deadline: deadline)
            return
        }
        state.progress.fallback = .skipped(.notNeeded)
        guard let target = routed else { state.progress.traffic = .failed(.noTraffic); return }
        // No reading, no verdict: the next pass tries again, and sees a tunnel that ended.
        guard case let .reading(before) = await tunnel.sample() else { return }
        guard let timeout = probeTimeout(deadline) else { state.progress.traffic = .failed(.timedOut); return }
        switch await probes.head(host: plan.host, address: target, timeout: timeout) {
        case .success:
            guard case let .reading(after) = await tunnel.sample() else { return }
            state.progress.traffic = after.rxBytes > before.rxBytes ? .passed : .failed(.noTraffic)
        case .noAnswer: state.progress.traffic = .failed(.noTraffic)
        case .timedOut: state.progress.traffic = .failed(.timedOut)
        }
    }

    private func isRouted(_ address: String) -> Bool {
        guard let address = try? IPAddressRange(address) else { return false }
        return plan.routes.contains { $0.contains(address) }
    }

    /// Split tunnel: received bytes must have grown since the handshake. With no DNS reply to count, one datagram into the
    /// tunnel makes the peer answer; that is weak evidence and the screen says so.
    private func growthStep(_ state: inout State, _ sample: IOSSelfTestSample, deadline _: Duration) async {
        guard state.progress.fallback != .passed else { return }
        var latest = sample
        // This sample may be the baseline itself, read before the DNS reply arrived: look again before judging.
        if state.baselineRx.map({ sample.rxBytes > $0 }) != true {
            if state.progress.dns != .passed, let target = plan.nudgeTarget { await probes.nudge(address: target) }
            if case let .reading(after) = await tunnel.sample() { latest = after }
        }
        let grew = state.baselineRx.map { latest.rxBytes > $0 } ?? false
        state.progress.fallback = grew ? .passed : .failed(.noTraffic)
    }

    /// The tunnel ended: the first step that had not passed is the one it ended under.
    private func down(_ state: inout State) {
        state.ended = true
        let order: [WritableKeyPath<IOSSelfTestProgress, IOSSelfTestStepState>] = [\.handshake, \.dns, \.traffic]
        for step in order where state.progress[keyPath: step] != .passed && state.progress[keyPath: step] != .skipped(.noDNS) {
            if step == \.traffic, state.progress.fallback == .passed { break }
            state.progress[keyPath: step] = .failed(.tunnelDown)
            return
        }
    }

    private func probeTimeout(_ deadline: Duration) -> Duration? {
        let left = deadline - clock.now
        return left > .zero ? min(plan.probeTimeout, left) : nil
    }
}

/// Decides when the test starts. The test runs only in the foreground: a suspended app cannot probe, and the budget must not
/// run out while it is suspended. Leaving the foreground cancels the run (an interruption, nothing judged) and returning
/// starts it again from the beginning with a fresh budget, so the same inputs give the same answer after every return.
public nonisolated enum IOSSelfTestGate {
    public static func tunnelToTest(
        progress: IOSMigrationProgress?, runningID: UUID?, isActive: Bool, reportIsCurrent: Bool,
        inForeground: Bool, connectionStart: Date?, knownIDs: [UUID],
    ) -> UUID? {
        guard inForeground, isActive, reportIsCurrent, connectionStart != nil, let id = runningID,
              knownIDs.contains(id), progress?.selfTestDue(for: id) == true
        else { return nil }
        return id
    }
}

/// The one DNS query the test sends: an A record for the test host, and the check that a reply answers it.
public nonisolated enum IOSSelfTestDNS {
    /// A standard recursive A query. Nil when the host is not a valid name.
    public static func query(host: String, id: UInt16) -> [UInt8]? {
        var bytes: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return nil }
        for label in labels {
            let text = Array(label.utf8)
            guard (1 ... 63).contains(text.count) else { return nil }
            bytes.append(UInt8(text.count)); bytes += text
        }
        return bytes + [0, 0, 1, 0, 1]
    }

    /// A reply to this query: it echoes the id and is marked as a response. Its response code does not matter (a split-DNS
    /// resolver that refuses the name still proves the round trip through the tunnel).
    public static func isReply(_ reply: [UInt8], to query: [UInt8]) -> Bool {
        reply.count >= 12 && query.count >= 12 && reply[0] == query[0] && reply[1] == query[1] && reply[2] & 0x80 != 0
    }
}
