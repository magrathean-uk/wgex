// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXPolicy

public struct SyntheticDNSValue: Sendable, Equatable {
    public let configuration: DNSConfiguration
    public let searchOrder: Int
    public init(configuration: DNSConfiguration, searchOrder: Int) throws {
        guard searchOrder >= 0, !configuration.servers.isEmpty,
              configuration.servers.allSatisfy({ !$0.contains("/") && (try? IPAddressRange($0)) != nil }),
              (configuration.searchDomains + configuration.matchDomains).allSatisfy({
                  $0.utf8.count <= 253 && $0.utf8.allSatisfy { $0 >= 0x20 && $0 < 0x7F }
              }) else { throw DaemonFailure.portSystem(code: EINVAL) }
        self.configuration = DNSConfiguration(
            servers: configuration.servers, searchDomains: configuration.searchDomains,
            matchDomains: configuration.matchDomains.isEmpty ? [""] : configuration.matchDomains,
        )
        self.searchOrder = searchOrder
    }
}

public protocol DNSSession: Sendable {
    func read(key: String) async throws -> SyntheticDNSValue?
    func remove(key: String) async throws
    func addTemporary(key: String, value: SyntheticDNSValue) async throws
    func resolverListing() async throws -> String
    /// A number that changes when what configd builds its resolver list from has changed, read without starting a process;
    /// nil when the session cannot tell.
    func resolverRevision() async throws -> UInt64?
}

public extension DNSSession {
    /// Sessions that cannot tell have their listing read at every check.
    func resolverRevision() async throws -> UInt64? {
        nil
    }
}

/// Synthetic DNS mutation and observation use the canonical daemon failure type.
public protocol DaemonDNSConfiguring: Sendable {
    /// Publishes this generation's synthetic resolver configuration.
    func apply(_ configuration: DNSConfiguration, generation: Generation) async throws(DaemonFailure)
    /// Removes this generation's owned DNS key.
    func remove(generation: Generation) async throws(DaemonFailure)
    /// Reports the configuration currently observed in configd.
    func current() async -> DNSConfiguration?
    /// Checks the journalled key and resolver ordering; unsupported verification fails closed.
    func verify(_ resources: GenerationResources) async throws
    /// The same check for the regular tick of an undisturbed tunnel. It may trust the last resolver listing for a while, but
    /// never the key.
    func verifyPeriodically(_ resources: GenerationResources) async throws
    /// Reads exactly this configd key; a missing key never proves ownership.
    func read(key: String) async throws -> SyntheticDNSValue?
}

public extension DaemonDNSConfiguring {
    /// Ports without a configd reader cannot claim ownership of a DNS key.
    func read(key _: String) async throws -> SyntheticDNSValue? {
        nil
    }

    /// A port without verification support requests idempotent reapplication.
    func verify(_: GenerationResources) async throws {
        throw DaemonFailure.portNotOwned
    }

    /// A port that remembers nothing checks everything.
    func verifyPeriodically(_ resources: GenerationResources) async throws {
        try await verify(resources)
    }
}

public actor DNSConfigurator: DaemonDNSConfiguring {
    /// The last listing that showed the tunnel's servers first, and what it was read for.
    private struct VerifiedListing {
        let key: String
        let value: SyntheticDNSValue
        let revision: UInt64
        let readAt: Duration
    }

    /// How long a verified listing stands while configd reports no change. Reading one starts `scutil`.
    package static let listingInterval = Duration.seconds(60)

    private let journal: any DaemonJournalling
    private let session: any DNSSession
    private let searchOrder: Int
    private let slot = SerialOperationSlot()
    private let clock: any DaemonClock
    private var published: [String: SyntheticDNSValue] = [:]
    private var verifiedListing: VerifiedListing?
    /// SearchOrder is provisional until the DNS precedence lab spike. No primary IPv4 entity is written.
    public init(
        journal: any DaemonJournalling, session: any DNSSession, searchOrder: Int = 1, clock: any DaemonClock = ContinuousDaemonClock(),
    ) {
        self.journal = journal; self.session = session; self.searchOrder = searchOrder; self.clock = clock
    }

    public static func key(profileID: UUID) -> String {
        "State:/Network/Service/\(profileID.uuidString)/DNS"
    }

    public func apply(_ configuration: DNSConfiguration, generation: Generation) async throws(DaemonFailure) {
        try await slot.acquirePort(); defer { slot.release() }
        do {
            let resource = try resource(generation)
            guard resource.dns == configuration, let key = resource.dnsKey else { throw DaemonFailure.portNotOwned }
            let value = try SyntheticDNSValue(configuration: configuration, searchOrder: searchOrder)
            // Conditional removal preserves an administrator's replacement. Updates always remove then add.
            if let existing = try await session.read(key: key), existing != value, published[key] != existing {
                throw DaemonFailure.portNotOwned
            }
            try await session.remove(key: key)
            try await session.addTemporary(key: key, value: value)
            published[key] = value
        } catch let error as DaemonFailure where error.isPortFailure { throw error }
        catch { throw .portSystem(code: EIO) }
    }

    public func remove(generation: Generation) async throws(DaemonFailure) {
        try await slot.acquirePort(); defer { slot.release() }
        do {
            guard let resource = journal.snapshot().resources.first(where: { $0.generation == generation }),
                  let key = resource.dnsKey, let configuration = resource.dns else { return }
            let expected = try SyntheticDNSValue(configuration: configuration, searchOrder: searchOrder)
            let existing = try await session.read(key: key)
            guard let existing, existing == expected else {
                // Gone or replaced: what was published here no longer makes a later value at this key ours.
                if published[key] != existing { published.removeValue(forKey: key) }
                return
            }
            try await session.remove(key: key)
            published.removeValue(forKey: key)
        } catch let error as DaemonFailure where error.isPortFailure { throw error }
        catch { throw .portSystem(code: EIO) }
    }

    /// Reads the actual synthetic value through the configd session, without consulting expected resources.
    public func read(key: String) async throws -> SyntheticDNSValue? {
        try await session.read(key: key)
    }

    public func current() async -> DNSConfiguration? {
        guard let resource = journal.snapshot().resources.last(where: { $0.dnsKey != nil }), let key = resource.dnsKey else { return nil }
        return try? await session.read(key: key)?.configuration
    }

    public func verify(_ resources: GenerationResources) async throws {
        try await verify(resources, periodic: false)
    }

    public func verifyPeriodically(_ resources: GenerationResources) async throws {
        try await verify(resources, periodic: true)
    }

    private func verify(_ resources: GenerationResources, periodic: Bool) async throws {
        guard let configuration = resources.dns, let key = resources.dnsKey else { return }
        let expected = try SyntheticDNSValue(configuration: configuration, searchOrder: searchOrder)
        guard try await session.read(key: key) == expected else { throw DaemonFailure.portNotOwned }
        // Read before the listing: a change that lands between the two is seen at the next check.
        let revision = try await session.resolverRevision()
        if periodic, let last = verifiedListing, last.key == key, last.value == expected, last.revision == revision,
           clock.now - last.readAt < Self.listingInterval
        {
            return
        }
        verifiedListing = nil
        let listing = try await session.resolverListing()
        guard ScutilDNSParser.verifies(
            expected,
            in: listing,
            interfaceName: resources.identity?.name,
            interfaceIndex: resources.identity?.interfaceIndex,
        )
        else { throw DaemonFailure.portSystem(code: EIO) }
        if let revision {
            verifiedListing = VerifiedListing(key: key, value: expected, revision: revision, readAt: clock.now)
        }
    }

    private func resource(_ generation: Generation) throws -> GenerationResources {
        let document = journal.snapshot()
        guard document.generation == generation,
              let resource = document.resources.first(where: { $0.generation == generation }),
              let profileID = document.intent?.profileID, resource.dnsKey == Self.key(profileID: profileID)
        else { throw DaemonFailure.portNotOwned }
        return resource
    }
}
