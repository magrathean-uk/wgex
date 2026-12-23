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

        /// The service runs and answers: nothing serves its Mach name before approval or after an unregister.
        internal var registered: Bool {
            state.withLock { $0 == .enabled }
        }

        internal func set(_ next: ServiceState) {
            state.withLock { $0 = next }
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

    /// Stub daemon: answers the handshake while its service is registered, records `uninstall` with its authorisation, and
    /// reports a held uninstall. `outlives`: it still answers after macOS removed the registration.
    internal actor UninstallDaemon: XPCTransport {
        private let log: UninstallLog
        private var failures: [DaemonError]
        private let held: UninstallProgress?
        private let service: ServiceStub
        private let outlives: Bool
        internal private(set) var uninstallAuthorisations: [Data?] = []
        internal private(set) var mutating = 0

        internal init(log: UninstallLog, service: ServiceStub, failures: [DaemonError], held: UninstallProgress?, outlives: Bool) {
            self.log = log; self.failures = failures; self.held = held; self.service = service; self.outlives = outlives
        }

        internal func connect(callbacks _: XPCClientCallbacks) throws {
            guard outlives || service.registered else { throw DaemonError.disconnected }
        }

        internal func invalidate() {}

        internal func send(_ envelope: Data, secrets _: Data?) async throws -> Data {
            let decoded = try Envelope.decode(envelope)
            switch decoded.body {
            case .hello:
                return try WireCodec.encode(Reply.hello(.init(
                    daemonVersion: "1", daemonBuild: 10, protocolVersion: Envelope.currentProtocolVersion, minimumClientBuild: 1,
                )))
            case .status: return try WireCodec.encode(Reply.status(.idle))
            case .statusTelemetry:
                var telemetry = StatusTelemetry(status: .idle)
                telemetry.uninstall = held
                return try WireCodec.encode(Reply.statusTelemetry(telemetry))
            case let .uninstall(purgeState):
                log.append("daemon.uninstall(\(purgeState))")
                uninstallAuthorisations.append(decoded.authorization)
                if !failures.isEmpty {
                    return try WireCodec.encode(Reply.error(failures.removeFirst()))
                }
                return try WireCodec.encode(Reply.ok)
            default:
                mutating += 1
                return try WireCodec.encode(Reply.ok)
            }
        }
    }
#endif
