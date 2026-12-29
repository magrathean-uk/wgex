// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXPolicy

/// The addresses of one name, and whether every address family this network can use was really answered.
public struct UnderlayAnswer: Sendable, Equatable {
    public var addresses: [String]
    /// False when a lookup failed (a lost packet, a server that did not answer in time) for a family the network can use: the
    /// name may have addresses this answer lacks. A family answered with no records is a complete answer.
    public var complete: Bool

    public init(addresses: [String], complete: Bool = true) {
        self.addresses = addresses; self.complete = complete
    }
}

/// Endpoint resolution and cache invalidation belong to the same daemon port.
public protocol DaemonUnderlayResolving: Sendable {
    /// Compatibility entry for explicitly bound, stateless ports.
    func resolve(host: String, interfaceIndex: UInt32) async throws(DaemonFailure) -> [String]
    /// Resolves using both physical families and the primary service's DNS servers.
    func resolve(host: String, underlay: UnderlaySnapshot) async throws(DaemonFailure) -> [String]
    /// `resolve(host:underlay:)`, saying whether a family could not be looked up.
    func answer(host: String, underlay: UnderlaySnapshot) async throws(DaemonFailure) -> UnderlayAnswer
    /// Resolves through the tunnel: the query leaves on the tunnel interface `interfaceIndex` and goes to `servers`, the
    /// tunnel's own DNS servers. Nothing is ever sent to the physical network.
    func resolve(host: String, throughTunnel interfaceIndex: UInt32, servers: [String]) async throws(DaemonFailure) -> [String]
    /// `resolve(host:throughTunnel:servers:)`, saying whether a family could not be looked up.
    func answer(host: String, throughTunnel interfaceIndex: UInt32, servers: [String]) async throws(DaemonFailure) -> UnderlayAnswer
    /// Discards cached answers after a path or service change.
    func invalidate() async
}

public extension DaemonUnderlayResolving {
    /// Legacy stateless ports resolve on the preferred physical interface.
    func resolve(host: String, underlay: UnderlaySnapshot) async throws(DaemonFailure) -> [String] {
        try await resolve(host: host, interfaceIndex: underlay.v6 ?? underlay.v4 ?? 0)
    }

    /// A port that reports no families answers for all of them.
    func answer(host: String, underlay: UnderlaySnapshot) async throws(DaemonFailure) -> UnderlayAnswer {
        try await UnderlayAnswer(addresses: resolve(host: host, underlay: underlay))
    }

    /// A port that cannot resolve through the tunnel answers nothing; the caller never falls back to the physical network.
    func resolve(host _: String, throughTunnel _: UInt32, servers _: [String]) async throws(DaemonFailure) -> [String] {
        throw .portNoAnswer
    }

    func answer(host: String, throughTunnel interfaceIndex: UInt32, servers: [String]) async throws(DaemonFailure) -> UnderlayAnswer {
        try await UnderlayAnswer(addresses: resolve(host: host, throughTunnel: interfaceIndex, servers: servers))
    }

    /// Stateless resolvers have no cache to invalidate.
    func invalidate() async {}
}

public protocol EngineResolveCalling: Sendable {
    func resolve(host: String, v4: UInt32?, v6: UInt32?, resolvers: [String]) async throws -> Data
}

public struct EngineResolution: Decodable, Sendable, Equatable {
    public let a: [String]?
    public let aaaa: [String]?
    public let ttl: UInt32
    public let error: String?
    /// The record types ("a", "aaaa") no server answered; absent from a resolver that does not tell them apart.
    public let failed: [String]?

    /// Whether every family the network can use was answered, with or without records.
    package func isComplete(on underlay: UnderlaySnapshot) -> Bool {
        let failed = failed ?? []
        return !(failed.contains("a") && underlay.v4 != nil) && !(failed.contains("aaaa") && underlay.ipv6DefaultRouteAvailable)
    }
}

public actor UnderlayResolver: DaemonUnderlayResolving {
    private struct CacheKey: Hashable { let host: String; let underlay: UnderlaySnapshot }
    private struct Cached: Sendable { let expires: Duration; let addresses: [String] }
    private let engine: any EngineResolveCalling
    private let clock: any DaemonClock
    private var cache: [CacheKey: Cached] = [:]
    private var revision: UInt64 = 0
    public init(engine: any EngineResolveCalling, clock: any DaemonClock = ContinuousDaemonClock()) {
        self.engine = engine; self.clock = clock
    }

    public func invalidate() async {
        cache = [:]; revision &+= 1
    }

    public func resolve(host: String, interfaceIndex: UInt32) async throws(DaemonFailure) -> [String] {
        // The legacy seam cannot safely discover primary-service resolvers. Never use the host's default resolver.
        throw .portNoAnswer
    }

    public func resolve(host: String, underlay: UnderlaySnapshot) async throws(DaemonFailure) -> [String] {
        try await answer(host: host, underlay: underlay).addresses
    }

    public func answer(host: String, underlay: UnderlaySnapshot) async throws(DaemonFailure) -> UnderlayAnswer {
        guard underlay.v4 != nil || underlay.v6 != nil, !underlay.resolvers.isEmpty,
              !host.isEmpty, host.utf8.count <= 253, !host.utf8.contains(0)
        else { throw .portNoAnswer }
        let key = CacheKey(host: host, underlay: underlay)
        if let cached = cache[key], clock.now < cached.expires {
            return UnderlayAnswer(addresses: cached.addresses)
        }
        let queryRevision = revision
        do {
            let servers = try underlay.resolvers.map { try PFResolver($0).address.text }
            let data = try await engine.resolve(host: host, v4: underlay.v4, v6: underlay.v6, resolvers: servers)
            guard data.count <= 65536 else { throw DaemonFailure.portNoAnswer }
            let decoded = try JSONDecoder().decode(EngineResolution.self, from: data)
            guard decoded.error == nil || decoded.error == "" else { throw DaemonFailure.portNoAnswer }
            let addresses = Self.order((decoded.aaaa ?? []) + (decoded.a ?? []), prefersIPv6: underlay.v6 != nil)
            guard !addresses.isEmpty else { throw DaemonFailure.portNoAnswer }
            // An answer with a family missing is good for this attempt only; the next one asks again.
            guard decoded.isComplete(on: underlay) else { return UnderlayAnswer(addresses: addresses, complete: false) }
            // An answer from before an invalidation neither enters the cache nor evicts from it.
            if revision == queryRevision {
                if cache.count >= 128 {
                    cache = [:]
                }
                cache[key] = Cached(expires: clock.now + .seconds(decoded.ttl), addresses: addresses)
            }
            return UnderlayAnswer(addresses: addresses)
        } catch let error as DaemonFailure where error.isPortFailure { throw error }
        catch { throw .portNoAnswer }
    }

    /// Binds the engine's lookup to the tunnel interface for both families and asks only the tunnel's servers. Answers are
    /// never cached: the caller times its own refreshes, and a physical-network cache entry can never answer for it.
    public func resolve(host: String, throughTunnel interfaceIndex: UInt32, servers: [String]) async throws(DaemonFailure) -> [String] {
        try await answer(host: host, throughTunnel: interfaceIndex, servers: servers).addresses
    }

    public func answer(
        host: String, throughTunnel interfaceIndex: UInt32, servers: [String],
    ) async throws(DaemonFailure) -> UnderlayAnswer {
        guard interfaceIndex > 0, !servers.isEmpty, !host.isEmpty, host.utf8.count <= 253, !host.utf8.contains(0) else {
            throw .portNoAnswer
        }
        do {
            let literals = try servers.map { text -> String in
                guard !text.contains("/"), !text.contains("%"),
                      let address = try? IPAddressRange(text) else { throw DaemonFailure.portNoAnswer }
                return address.address
            }
            let data = try await engine.resolve(host: host, v4: interfaceIndex, v6: interfaceIndex, resolvers: literals)
            guard data.count <= 65536 else { throw DaemonFailure.portNoAnswer }
            let decoded = try JSONDecoder().decode(EngineResolution.self, from: data)
            guard decoded.error == nil || decoded.error == "" else { throw DaemonFailure.portNoAnswer }
            let addresses = Self.order((decoded.aaaa ?? []) + (decoded.a ?? []), prefersIPv6: false)
            guard !addresses.isEmpty else { throw DaemonFailure.portNoAnswer }
            return UnderlayAnswer(addresses: addresses, complete: (decoded.failed ?? []).isEmpty)
        } catch let error as DaemonFailure where error.isPortFailure { throw error }
        catch { throw .portNoAnswer }
    }

    /// RFC 8305 section 4: alternate families, preserve order within a family, deduplicate canonical literals.
    public nonisolated static func order(_ addresses: [String], prefersIPv6: Bool) -> [String] {
        let unique = literals(addresses)
        let first = unique.filter { $0.isIPv6 == prefersIPv6 }.map(\.address)
        let second = unique.filter { $0.isIPv6 != prefersIPv6 }.map(\.address)
        return (0 ..< max(first.count, second.count)).flatMap { index in
            (index < first.count ? [first[index]] : []) + (index < second.count ? [second[index]] : [])
        }
    }

    public nonisolated static func validLiterals(_ addresses: [String]) -> [String] {
        literals(addresses).map(\.address)
    }

    /// The addresses that are plain literals, parsed once, each canonical address at its first occurrence.
    private nonisolated static func literals(_ addresses: [String]) -> [IPAddressRange] {
        var seen: Set<String> = []
        return addresses.compactMap { text -> IPAddressRange? in
            guard !text.contains("/"), let address = try? IPAddressRange(text), seen.insert(address.address).inserted else { return nil }
            return address
        }
    }
}
