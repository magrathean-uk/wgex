// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS)
    import Foundation
    import Synchronization
    import Testing
    import WGEXCore
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    @testable import WGEXUI

    /// The one ordered log every stub writes to, so a test can judge the sequence across daemon, services and stores.
    internal final nonisolated class UninstallLog: Sendable {
        private let entries = Mutex<[String]>([])

        internal func append(_ entry: String) {
            entries.withLock { $0.append(entry) }
        }

        internal var all: [String] {
            entries.withLock { $0 }
        }

        internal func count(_ entry: String) -> Int {
            all.count(where: { $0 == entry })
        }
    }

    internal nonisolated struct VM: SysctlReading {
        internal let present: Bool
        internal func integer(named _: String) -> Int64? {
            present ? 1 : 0
        }
    }

    internal nonisolated struct StubFailure: Error {}

    /// Fails the first `count` calls.
    internal final nonisolated class Countdown: Sendable {
        private let remaining: Mutex<Int>

        internal init(_ count: Int) {
            remaining = Mutex(count)
        }

        internal func take() -> Bool {
            remaining.withLock { value in
                defer { value = max(0, value - 1) }
                return value > 0
            }
        }
    }

    /// Recording `SMAppService` stand-in: every call is logged; `register` must never appear.
    internal final nonisolated class ServiceStub: Sendable {
        internal let name: String
        private let log: UninstallLog
        private let state: Mutex<ServiceState>
        private let failures: Countdown

        internal init(_ name: String, log: UninstallLog, state: ServiceState = .enabled, failures: Int = 0) {
            self.name = name; self.log = log; self.state = Mutex(state); self.failures = Countdown(failures)
        }

        internal var operations: ServiceController.Operations {
            ServiceController.Operations(
                register: { [self] in log.append("\(name).register"); state.withLock { $0 = .enabled } },
                unregister: { [self] in
                    log.append("\(name).unregister")
                    if failures.take() {
                        throw StubFailure()
                    }
                    state.withLock { $0 = .notRegistered }
                },
                status: { [self] in log.append("\(name).status"); return state.withLock { $0 } },
                openApproval: { [self] in log.append("\(name).openApproval") },
                plistExists: { true },
            )
        }

        internal func controller(guarded: Bool = false) -> ServiceController {
            ServiceController(operations: operations, sysctl: VM(present: !guarded), isDebugBuild: true)
        }
    }
#endif
