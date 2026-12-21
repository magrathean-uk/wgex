// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation

    /// What the first-connect self-test concluded (docs/design/migration.md section 4).
    public nonisolated enum FirstConnectSelfTestOutcome: Sendable, Equatable {
        case passed
        /// `reason` is the plain cause the user reads ("no handshake with the server"). The test implementation has already
        /// disconnected and removed WGEX's own changes.
        case failed(reason: String)
        /// No test is available in this build. The flow carries on as if it passed.
        case notRun
    }

    /// THE SEAM for the first-connect self-test. A separate change adds the daemon request (`runSelfTest`, design
    /// section 4.2) and supplies an implementation that starts the cutover trial, runs the three checks, then confirms or
    /// aborts. Until then `NoOpFirstConnectSelfTest` is installed and reports `.notRun`.
    ///
    /// Contract: called once per migrated tunnel, after that tunnel is up from an ordinary start (the trial is not armed
    /// before it; moving the seam ahead of the first start is the daemon change's call). Pass or `.notRun` lets the flow
    /// apply the kill-switch choice to that tunnel and show the "remove the old setup" suggestion. On `.failed` the
    /// implementation must itself stop the tunnel and undo what WGEX changed (the flow only shows the cause and applies
    /// nothing); the tunnel stays waiting for its first connection.
    public nonisolated protocol FirstConnectSelfTesting: Sendable {
        func run(profileID: UUID) async -> FirstConnectSelfTestOutcome
        /// Whether `run` really tests the connection. False for the no-op: the flow then wants a handshake of the
        /// connection's own before it applies anything that blocks traffic.
        var performsTest: Bool { get }
    }

    public extension FirstConnectSelfTesting {
        nonisolated var performsTest: Bool { true }
    }

    /// The default: no test, nothing sent anywhere.
    public nonisolated struct NoOpFirstConnectSelfTest: FirstConnectSelfTesting {
        public init() {}
        public var performsTest: Bool { false }
        public func run(profileID _: UUID) async -> FirstConnectSelfTestOutcome { .notRun }
    }
#endif
