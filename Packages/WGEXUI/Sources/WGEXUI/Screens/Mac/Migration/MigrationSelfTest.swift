// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation

    /// What the first-connect self-test concluded (docs/design/migration.md section 4).
    public nonisolated enum FirstConnectSelfTestOutcome: Sendable, Equatable {
        case passed
        /// `reason` is the plain cause the user reads ("no handshake with the server"). The test implementation has already
        /// disconnected and removed WGEX's own changes.
        case failed(reason: String)
        /// The test gave no verdict (no daemon, a refusal, a dropped connection) or its rollback could not be confirmed. The
        /// implementation has asked the daemon to end the trial, which also ends it by itself at its deadline; the flow says so
        /// and applies nothing. `reason` is the plain cause.
        case interrupted(reason: String)
        /// The person chose Cancel Test. The implementation has ended the trial and disconnected; the tunnel stays saved, untested,
        /// with nothing armed, and nothing of the other WireGuard app was touched.
        case cancelled
        /// The service refused to start the tunnel because another VPN (or the official WireGuard app) is connected: routes that
        /// are not WGEX's are in the way. Nothing was changed, and the test never ran.
        case anotherVPNActive
        /// No test is available in this build. The flow carries on as if it passed.
        case notRun
    }

    /// THE SEAM for the first-connect self-test. The Mac app installs the daemon-backed conformer
    /// (`MacFirstConnectSelfTest`): it starts the tunnel as a cutover trial, runs the checks and confirms or rolls back.
    /// Without a daemon (previews, tests) `NoOpFirstConnectSelfTest` stays and reports `.notRun`.
    ///
    /// Contract: the first connection of a migrated tunnel IS the trial. `start` is that connection: the app calls it in place
    /// of the ordinary start, so nothing is connected, dropped and connected again, and no traffic enters an untested tunnel.
    /// Pass lets the flow apply the kill-switch choice to that tunnel and show the "remove the old setup" suggestion. On
    /// `.failed` the implementation must itself have disconnected and undone what WGEX changed (the flow only shows the cause
    /// and applies nothing); the tunnel stays waiting for its first connection.
    ///
    /// `run` is for a connection that is already up (the service started it at login or on demand). It must never drop that
    /// connection to test it.
    public nonisolated protocol FirstConnectSelfTesting: Sendable {
        /// Starts the tunnel as the trial and answers with its verdict. Called instead of an ordinary start.
        func start(profileID: UUID) async -> FirstConnectSelfTestOutcome
        func run(profileID: UUID) async -> FirstConnectSelfTestOutcome
        /// Cancel Test. The flow cancels the task `run` runs in and then calls this: `run` answers `.cancelled` when it sees its
        /// task cancelled, and this ends what the test has going (the armed trial, or the tunnel) without waiting for that. Safe
        /// at any point of the test, including before its trial is armed; a call with nothing running does nothing.
        func cancel(profileID: UUID) async
        /// Whether `run` really tests the connection. False for the no-op: the flow then wants a handshake of the
        /// connection's own before it applies anything that blocks traffic.
        var performsTest: Bool { get }
    }

    public extension FirstConnectSelfTesting {
        nonisolated var performsTest: Bool { true }
        nonisolated func cancel(profileID _: UUID) async {}
        nonisolated func start(profileID: UUID) async -> FirstConnectSelfTestOutcome { await run(profileID: profileID) }
    }

    /// The default: no test, nothing sent anywhere.
    public nonisolated struct NoOpFirstConnectSelfTest: FirstConnectSelfTesting {
        public init() {}
        public var performsTest: Bool { false }
        public func run(profileID _: UUID) async -> FirstConnectSelfTestOutcome { .notRun }
    }
#endif
