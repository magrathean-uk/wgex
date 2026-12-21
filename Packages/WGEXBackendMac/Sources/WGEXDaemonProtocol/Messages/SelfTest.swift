// SPDX-License-Identifier: MIT

/// Why a self-test step failed (docs/design/migration.md section 4.2).
public enum SelfTestFailure: String, Codable, Sendable, Hashable, CaseIterable {
    /// No peer completed a handshake within the budget.
    case noHandshake
    /// The tunnel's DNS server gave no usable answer.
    case dnsNoAnswer
    /// The probe went out and nothing came back: no HTTP status line, no TCP connect, no received bytes.
    case noTraffic
    /// A probe, or the whole budget, ran out of time.
    case timedOut
    /// The tunnel ended while the test ran.
    case tunnelDown
}

/// Why a step was not run, so the screen can say which evidence was used.
public enum SelfTestSkipReason: String, Codable, Sendable, Hashable, CaseIterable {
    /// No DNS server the test can use: the profile has none, its DNS policy leaves the system resolvers in charge, or none of
    /// its servers lies inside the routes the tunnel installed (such a server is reached outside the tunnel). When in doubt the
    /// step is skipped, never failed.
    case noDNS
    /// An address of the HEAD host lies outside the routes the tunnel installed (a split tunnel, or an excluded range), so an
    /// interface-bound probe would find no route.
    case splitTunnel
    /// The DNS answer held no address the HEAD can use (none, or only unspecified, loopback, link-local or multicast ones),
    /// or the tunnel has no IPv4 route.
    case noUsableAddress
    /// The step is not needed because another one supplied the evidence (a full tunnel needs no fallback).
    case notNeeded
    /// An earlier step failed or the tunnel ended, so this one was never reached.
    case notAttempted
}

/// One step's typed outcome.
public enum SelfTestStepOutcome: Codable, Sendable, Hashable {
    case passed
    case failed(SelfTestFailure)
    case notApplicable(SelfTestSkipReason)

    /// True for `failed`.
    public var isFailure: Bool {
        if case .failed = self { true } else { false }
    }
}

/// The outcome of ``Request/runSelfTest(deadlineSeconds:)``, one typed outcome per step.
public struct SelfTestResult: Codable, Sendable, Hashable {
    /// Some peer completed a handshake.
    public var handshake: SelfTestStepOutcome
    /// One A query through the tunnel to the first DNS server that lies inside the installed routes. Any well-formed reply
    /// counts, whatever its response code (a split-DNS resolver refusing the name still proves the round trip).
    /// `notApplicable(.noDNS)` without a usable server.
    public var dns: SelfTestStepOutcome
    /// HTTPS HEAD to captive.apple.com, only when a resolved address is inside the installed routes.
    public var traffic: SelfTestStepOutcome
    /// The split-tunnel and no-DNS evidence: a TCP connect to the DNS server on port 53 (a reset counts as an answer, when
    /// there is a server) plus growth of the received-bytes counter since the first handshake. Without DNS the only evidence
    /// is that growth, helped by one datagram sent into the tunnel so the peer's passive keepalive arrives: weak evidence.
    /// `notApplicable(.notNeeded)` when `traffic` ran.
    public var fallback: SelfTestStepOutcome
    /// Seconds the test ran.
    public var elapsedSeconds: Int
    /// The daemon ended the trial (rolled it back) because this test failed. False for a pass, and for a failure that left the
    /// tunnel as it was (it ended meanwhile, or the rollback itself failed and was logged).
    public var disconnected: Bool

    public init(
        handshake: SelfTestStepOutcome, dns: SelfTestStepOutcome, traffic: SelfTestStepOutcome,
        fallback: SelfTestStepOutcome, elapsedSeconds: Int, disconnected: Bool = false,
    ) {
        self.handshake = handshake; self.dns = dns; self.traffic = traffic
        self.fallback = fallback; self.elapsedSeconds = elapsedSeconds; self.disconnected = disconnected
    }

    /// The tunnel ended before the first reading.
    public static func tunnelDown(elapsedSeconds: Int = 0) -> Self {
        Self(
            handshake: .failed(.tunnelDown), dns: .notApplicable(.notAttempted), traffic: .notApplicable(.notAttempted),
            fallback: .notApplicable(.notAttempted), elapsedSeconds: elapsedSeconds,
        )
    }

    /// Passing means the handshake passed, no step failed, and the real-traffic evidence holds: the HEAD passed, or (split
    /// tunnel, or no DNS) the fallback passed. Only a full tunnel requires the HEAD.
    public var passed: Bool {
        guard handshake == .passed, ![dns, traffic, fallback].contains(where: \.isFailure) else { return false }
        return traffic == .passed || fallback == .passed
    }
}
