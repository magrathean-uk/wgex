// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import WGEXDaemonProtocol

/// An enable child is held before execution until this record is durable.
public struct PFEnableAttempt: Codable, Sendable, Hashable {
    /// Kernel boot identity prevents PID reuse across boots from claiming foreign references.
    public let bootSession: UUID
    /// Actual child PID, preserved across exec into pfctl.
    public let pid: Int32
    /// Wall time of the write-ahead operation; diagnostic metadata only.
    public let at: Date
    /// Creates an attempt for an injected or suspended child.
    public init(bootSession: UUID, pid: Int32, at: Date) {
        self.bootSession = bootSession; self.pid = pid; self.at = at
    }
}

/// Token ownership and pending compensation are persisted atomically.
public struct PFTokenState: Codable, Sendable, Hashable {
    /// Only a numeric token returned by pfctl or proved by an enable attempt.
    public var token: String?
    /// Boot in which the token was acquired; legacy tokens have no identity and are discarded.
    public var bootSession: UUID?
    /// Child process that acquired the current token; required for adoption or release.
    public var pid: Int32?
    /// An enable whose result has not yet been durably acknowledged.
    public var attempt: PFEnableAttempt?
    /// Tunnel addresses whose port translation states may still exist (M08-T19): journalled before any load with a nat
    /// section and cleared once their states are verified clean. A restart kills them right after the blocking
    /// replacement. Absent in journals written before M08-T19.
    public var natSources: [String]?
    /// The interfaces of the nat sections those sources translated on (M08-T19 R1): a restart on another primary interface
    /// flushes and reads these, not its own. Absent in journals written before it.
    public var natInterfaces: [String]?
    /// A disconnect is on its way to the empty anchor and has not verified the empty load (M08-T19): the anchor may still
    /// hold the blocking text with the reference already released, so a restart recovers before it disconnects again.
    public var emptyPending: Bool?
    /// Resolvers the system-resolver exception may pass on the physical link, or whose states may remain (dnsfree review
    /// High 1): journalled before a load that may install them, killed after a restart's first load. Absent in older journals.
    public var dnsDestinations: [String]?
    /// Creates ownership state, including legacy or empty records.
    public init(
        token: String? = nil, bootSession: UUID? = nil, pid: Int32? = nil, attempt: PFEnableAttempt? = nil,
        natSources: [String]? = nil, natInterfaces: [String]? = nil, emptyPending: Bool? = nil, dnsDestinations: [String]? = nil,
    ) {
        self.token = token; self.bootSession = bootSession; self.pid = pid; self.attempt = attempt
        self.natSources = natSources; self.natInterfaces = natInterfaces; self.emptyPending = emptyPending
        self.dnsDestinations = dnsDestinations
    }

    /// The previous process left translation states or an unfinished disconnect to recover.
    public var needsNATRecovery: Bool {
        !(natSources ?? []).isEmpty || emptyPending == true
    }
}

/// Read once by daemon composition and injected into the enforcer.
public enum SystemBootSession {
    /// Reads the kernel's immutable identity for the current boot, without changing sysctl state.
    public static func read() throws -> UUID {
        #if os(macOS)
            var size = 0
            guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1, size <= 128 else {
                throw DaemonFailure.pfUnavailable
            }
            var bytes = [CChar](repeating: 0, count: size)
            guard sysctlbyname("kern.bootsessionuuid", &bytes, &size, nil, 0) == 0,
                  let value = UUID(uuidString: String(
                      decoding: bytes.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) },
                      as: UTF8.self,
                  ))
            else { throw DaemonFailure.pfUnavailable }
            return value
        #else
            throw DaemonFailure.pfUnavailable
        #endif
    }
}
