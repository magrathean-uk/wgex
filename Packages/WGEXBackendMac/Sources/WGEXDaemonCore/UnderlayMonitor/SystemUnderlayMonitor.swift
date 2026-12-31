// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import Network
import Synchronization
import SystemConfiguration
import WGEXCore
import WGEXDaemonProtocol

/// Observes primary physical interfaces, resolver addresses and path changes.
public actor SystemUnderlayMonitor: UnderlayMonitoring {
    private let notifications = SystemConfigurationNotifications()
    private var tasks: [Task<Void, Never>] = []
    private var model = UnderlayMonitorModel()
    private var sink: AsyncStream<UnderlayEvent>.Continuation?
    private let ownedDNSKeys: @Sendable () -> Set<String>
    #if os(macOS)
        private var pathMonitor: NWPathMonitor?
    #endif
    /// Creates the system adapter; runtime resources are acquired by its methods.
    public init(ownedDNSKeys: @escaping @Sendable () -> Set<String> = { [] }) {
        self.ownedDNSKeys = ownedDNSKeys
    }

    deinit { for task in tasks {
        task.cancel()
    } }

    /// Starts observing changes and returns a bounded event stream.
    public func start() async throws -> AsyncStream<UnderlayEvent> {
        #if os(macOS)
            #if WGEX_LAB_BUILD
                guard LabGuard.isLabHost() else { throw DaemonFailure.hostLabRequired }
            #endif
            guard tasks.isEmpty else { throw DaemonFailure.hostAlreadyStarted }
            let changes = try await notifications.start(ignoring: ownedDNSKeys)
            let pair = AsyncStream<UnderlayEvent>.makeStream(bufferingPolicy: .bufferingNewest(32))
            sink = pair.continuation
            let paths = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingNewest(16))
            let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.other, .loopback])
            monitor.pathUpdateHandler = { paths.continuation.yield($0.status == .satisfied) }
            monitor.start(queue: DispatchQueue(label: "WGEX.underlay.path")); pathMonitor = monitor
            tasks = [
                Task { [weak self] in for await _ in changes {
                    await self?.emit(satisfied: nil)
                } },
                Task { [weak self] in for await satisfied in paths.stream {
                    await self?.emit(satisfied: satisfied)
                } },
            ]
            return pair.stream
        #else
            throw DaemonFailure.hostUnsupportedPlatform
        #endif
    }

    /// Stops observation and releases owned notification resources.
    public func stop() async {
        for task in tasks {
            task.cancel()
        }; tasks = []
        #if os(macOS)
            pathMonitor?.cancel(); pathMonitor = nil
        #endif
        await notifications.stop(); sink?.finish(); sink = nil
    }

    #if os(macOS)
        private func emit(satisfied: Bool?) {
            do {
                let event = try Self.read(satisfied: satisfied, ignoring: ownedDNSKeys())
                // Yield only changed primary/path snapshots; periodic liveness runs independently.
                if model.receive(event) {
                    sink?.yield(event)
                }
            } catch {
                // Retain observation after transient configd errors; the merged consumer
                // re-reads and queues a failed batch for the daemon tick.
                sink?.yield(UnderlayEvent(
                    snapshot: model.current?.snapshot ?? UnderlaySnapshot(v4: nil, v6: nil, resolvers: [], interfaceNames: []),
                    satisfied: false, readFailed: true,
                ))
            }
        }
    #endif

    /// Reads a current snapshot from the system.
    public static func read(satisfied: Bool? = nil, ignoring ownedDNS: Set<String> = []) throws -> UnderlayEvent {
        #if os(macOS)
            #if WGEX_LAB_BUILD
                guard LabGuard.isLabHost() else { throw DaemonFailure.hostLabRequired }
            #endif
            return try UnderlayStoreReader.read { store in
                let reading = UnderlayServiceReading.collect(
                    keys: { SCDynamicStoreCopyKeyList(store, $0 as CFString) as? [String] ?? [] },
                    value: { SCDynamicStoreCopyValue(store, $0 as CFString) },
                    ignoring: ownedDNS,
                )
                let v4 = reading.ipv4, v6 = reading.ipv6
                let names = [v4["PrimaryInterface"], v6["PrimaryInterface"]].compactMap(\.self)
                let indexes = Dictionary(names.map { ($0, if_nametoindex($0)) }, uniquingKeysWith: { first, _ in first })
                let snapshot = UnderlayMonitorModel.snapshot(
                    ipv4: v4,
                    ipv6: v6,
                    indexes: indexes,
                    resolvers: reading.resolvers,
                    lanSubnets: reading.lanSubnets, supplementalResolvers: reading.supplementalResolvers,
                    interfaceAddresses: UnderlayStoreReader.addresses(of: names),
                )
                let mtu = try UnderlayStoreReader.mtu(of: names)
                return UnderlayEvent(snapshot: snapshot, satisfied: satisfied ?? (snapshot.v4 != nil || snapshot.v6 != nil), mtu: mtu)
            }
        #else
            throw DaemonFailure.hostUnsupportedPlatform
        #endif
    }
}

#if os(macOS)
    /// A synchronous cached store, protected because startup and notification reads may overlap.
    private enum UnderlayStoreReader {
        private static let store = Mutex<SCDynamicStore?>(nil)
        /// The MTU of the underlay (`UnderlayMonitorModel.underlayMTU`), from the link layer of the named interfaces.
        fileprivate static func mtu(of names: [String]) throws -> UInt16 {
            var observed: [UInt16] = []
            var list: UnsafeMutablePointer<ifaddrs>?
            guard getifaddrs(&list) == 0 else { throw DaemonFailure.hostSystem(errno) }
            defer { freeifaddrs(list) }
            var cursor = list
            while let item = cursor {
                defer { cursor = item.pointee.ifa_next }
                if names.contains(String(cString: item.pointee.ifa_name)),
                   item.pointee.ifa_addr?.pointee.sa_family == UInt8(AF_LINK), let raw = item.pointee.ifa_data
                {
                    observed.append(UInt16(clamping: raw.assumingMemoryBound(to: if_data.self).pointee.ifi_mtu))
                }
            }
            return UnderlayMonitorModel.underlayMTU(observed: observed)
        }

        /// The global IPv4 and IPv6 addresses of the named interfaces, as `pfctl -k` takes them. IPv6 link-local addresses are left
        /// out (they never leave the link, and no pass keeps state for them); a failed read gives none, and the snapshot's
        /// own configd addresses still apply.
        fileprivate static func addresses(of names: [String]) -> [String] {
            var list: UnsafeMutablePointer<ifaddrs>?
            guard getifaddrs(&list) == 0 else { return [] }
            defer { freeifaddrs(list) }
            var result: Set<String> = []
            var cursor = list
            while let item = cursor {
                defer { cursor = item.pointee.ifa_next }
                guard names.contains(String(cString: item.pointee.ifa_name)), let address = item.pointee.ifa_addr else { continue }
                var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let family = Int32(address.pointee.sa_family)
                guard family == AF_INET || family == AF_INET6,
                      getnameinfo(address, socklen_t(address.pointee.sa_len), &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) ==
                      0,
                      case let text = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self),
                      !text.contains("%"), !text.contains("/"),
                      let range = try? IPAddressRange(text), !isLinkLocal(range) else { continue }
                result.insert(range.address)
            }
            return result.sorted()
        }

        private static func isLinkLocal(_ range: IPAddressRange) -> Bool {
            range.isIPv6 && range.bytes[0] == 0xFE && range.bytes[1] & 0xC0 == 0x80
        }

        fileprivate static func read<T: Sendable>(_ body: @Sendable (SCDynamicStore) throws -> T) throws -> T {
            try store.withLock { store in
                if store == nil {
                    store = SCDynamicStoreCreate(nil, "WGEX underlay" as CFString, nil, nil)
                }
                guard let store else { throw DaemonFailure.hostSystem(SCError()) }
                return try body(store)
            }
        }
    }
#endif

#if os(macOS)
    /// What one snapshot takes from the dynamic store. Each service's IPv4 and IPv6 entity is read at most once, present
    /// or not, so that everything taken from it comes from the same observation. Nothing is kept for the next snapshot.
    package struct UnderlayServiceReading {
        package let ipv4: [String: String]
        package let ipv6: [String: String]
        /// The DNS servers of the primary services and, apart, of every other service that publishes any.
        package let resolvers: [String]
        package let supplementalResolvers: [String]
        package let lanSubnets: [IPAddressRange]

        package static func collect(
            keys: (String) -> [String], value: (String) -> Any?, ignoring ownedDNS: Set<String>,
        ) -> Self {
            var entities: [String: [String: Any]] = [:]
            func entity(_ service: String?, _ family: String) -> [String: Any] {
                guard let service else { return [:] }
                let key = "State:/Network/Service/\(service)/\(family)"
                if let known = entities[key] {
                    return known
                }
                let fields = value(key) as? [String: Any] ?? [:]
                entities[key] = fields
                return fields
            }
            func primary(_ family: String) -> [String: String] {
                let fields = value("State:/Network/Global/\(family)") as? [String: Any] ?? [:]
                var primary: [String: String] = ["PrimaryInterface", "PrimaryService", "Router"].reduce(into: [:]) { result, key in
                    if let field = fields[key] as? String {
                        result[key] = field
                    }
                }
                if family == "IPv4", let service = primary["PrimaryService"] {
                    let fields = entity(service, family)
                    primary["Router"] = fields["Router"] as? String
                    primary["Address"] = (fields["Addresses"] as? [String])?.first
                }
                if family == "IPv6", let service = primary["PrimaryService"] {
                    primary["NATAddress"] = UnderlayMonitorModel.ipv6NATAddress(entity(service, family))
                }
                return primary
            }

            let v4 = primary("IPv4"), v6 = primary("IPv6")
            let services = Set([v4["PrimaryService"], v6["PrimaryService"]].compactMap(\.self))
            let dnsKeys = keys("State:/Network/Service/.*/DNS")
                .filter { SystemConfigurationNotifications.isRelevant($0, ignoring: ownedDNS) }
            var resolvers: [String] = [], supplementalResolvers: [String] = []
            for key in dnsKeys.sorted() {
                let parts = key.split(separator: "/")
                guard parts.count == 5 else { continue }
                let service = String(parts[3])
                let fields = value(key) as? [String: Any] ?? [:]
                if services.contains(service) {
                    // The primary services' servers are not scoped, so no interface is looked up.
                    resolvers += UnderlayMonitorModel.resolverAddresses(fields, primary: true, interface: nil)
                } else {
                    let interface = ["IPv4", "IPv6"].compactMap { entity(service, $0)["InterfaceName"] as? String }.first
                    supplementalResolvers += UnderlayMonitorModel.resolverAddresses(fields, primary: false, interface: interface)
                }
            }

            let subnets = lanSubnets(entity(v4["PrimaryService"], "IPv4"), entity(v6["PrimaryService"], "IPv6"))
            return Self(
                ipv4: v4, ipv6: v6, resolvers: resolvers, supplementalResolvers: supplementalResolvers, lanSubnets: subnets,
            )
        }

        private static func lanSubnets(_ v4: [String: Any], _ v6: [String: Any]) -> [IPAddressRange] {
            UnderlayMonitorModel.lanSubnets(
                addresses: v4["Addresses"] as? [String] ?? [], masks: v4["SubnetMasks"] as? [String] ?? [],
                addressesV6: v6["Addresses"] as? [String] ?? [], prefixes: v6["PrefixLength"] as? [Int] ?? [],
            )
        }
    }
#endif

/// The IPv6 port translation's NAT66 target (M08-T20, M08-T15 section 1).
package extension UnderlayMonitorModel {
    /// Address flags configd copies from the kernel (`IN6_IFF_*`, netinet6/in6_var.h) that rule an address out: anycast,
    /// tentative, duplicated, detached, deprecated, optimistic and CLAT46.
    static let unusableIPv6Flags = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010 | 0x0200 | 0x1000
    /// `IN6_IFF_TEMPORARY`: a privacy address rotates, so a stable one is preferred.
    static let temporaryIPv6Flag = 0x0080

    /// The preferred global address of a `State:/Network/Service/<id>/IPv6` entity (`Addresses` with their `Flags`): a
    /// global unicast address (2000::/3) whose flags allow it as a source, a stable one before a temporary one, in
    /// configd's order otherwise. Nil when none, and nil without one flag word per address: Apple's publisher may omit
    /// `Flags`, and an address that may be deprecated is never the target (M08-T20 R1). A unique-local or link-local
    /// underlay has no public route for the translated source, so it leaves translation off.
    static func ipv6NATAddress(_ entity: [String: Any]) -> String? {
        let addresses = entity["Addresses"] as? [String] ?? []
        guard let flags = entity["Flags"] as? [Int], flags.count == addresses.count else { return nil }
        let candidates = zip(addresses, flags).compactMap { text, flag -> (rank: Int, address: String)? in
            guard !text.contains("/"), !text.contains("%"), flag & unusableIPv6Flags == 0,
                  let address = try? IPAddressRange(text), address.isIPv6, address.bytes[0] & 0xE0 == 0x20 else { return nil }
            return (flag & temporaryIPv6Flag != 0 ? 1 : 0, address.address)
        }
        return candidates.enumerated().min { ($0.element.rank, $0.offset) < ($1.element.rank, $1.offset) }?.element.address
    }
}

package extension UnderlayMonitorModel {
    /// Only supplemental DNS from non-primary services participates. Attach a known service interface to its addresses.
    static func resolverAddresses(_ fields: [String: Any], primary: Bool, interface: String?) -> [String] {
        if !primary {
            guard !(fields["SupplementalMatchDomains"] as? [String] ?? []).isEmpty,
                  let interface, !interface.hasPrefix("utun"), !interface.hasPrefix("lo"),
                  (try? PFInterface(interface)) != nil else { return [] }
        }
        return (fields["ServerAddresses"] as? [String] ?? []).map { address in
            guard !primary, !address.contains("%"), let interface, (try? PFInterface(interface)) != nil else { return address }
            return "\(address)%\(interface)"
        }
    }
}
