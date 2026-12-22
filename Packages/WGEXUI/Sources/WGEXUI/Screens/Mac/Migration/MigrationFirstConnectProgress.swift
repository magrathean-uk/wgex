// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation

    /// The first-connection test as the window shows it while it runs (docs/design/migration.md section 4). The service
    /// runs the checks and answers once, at the end; the window therefore shows only what it can see for itself: the
    /// handshake, from the tunnel's own status, and then "Checking…" for the name lookup and the web request, which the
    /// service runs one after the other within the same pass. Their verdicts are not shown here: the verdict page says what
    /// the test concluded.
    public nonisolated struct FirstConnectProgress: Equatable, Sendable {
        public enum StepState: Equatable, Sendable {
            case waiting, checking, passed

            public var text: String {
                switch self {
                case .waiting: PlatformStrings.selfTestWaiting
                case .checking: MigrationCopy.testChecking
                case .passed: PlatformStrings.selfTestPassed
                }
            }
        }

        public struct Row: Equatable, Sendable {
            public let title: String
            public let state: StepState
        }

        /// The tunnel under test.
        public let profileID: UUID
        /// Before the test asked the service to start it: a handshake older than this belongs to the connection that came
        /// before and proves nothing.
        public let startedAt: Date
        /// Cancel Test was chosen; the test is being ended.
        public internal(set) var cancelling = false

        public init(profileID: UUID, startedAt: Date) {
            self.profileID = profileID; self.startedAt = startedAt
        }

        /// The three steps, in the order the service runs them, by what the tunnel's last handshake says.
        public func rows(lastHandshake: Date?) -> [Row] {
            let shaken = lastHandshake.map { $0 > startedAt } ?? false
            return [
                Row(title: PlatformStrings.selfTestHandshakeRow, state: shaken ? .passed : .checking),
                Row(title: PlatformStrings.selfTestDNSRow, state: shaken ? .checking : .waiting),
                Row(title: PlatformStrings.selfTestTrafficRow, state: shaken ? .checking : .waiting),
            ]
        }

        /// The text of the Cancel control.
        public var cancelTitle: String { cancelling ? MigrationCopy.testCancelling : MigrationCopy.testCancel }
    }
#endif
