// SPDX-License-Identifier: MIT

public struct InterfaceConfiguration: Codable, Sendable, Hashable {
    public var addresses: [IPAddressRange] // ≥1
    public var listenPort: UInt16?
    /// 1280...1500 on Apple platforms: IPv6 minimum through the tunnel interface maximum.
    public var mtu: UInt16?
    public var dns: [DNSServer] // ≤64
    public var searchDomains: [String]
    /// Derived during import; display never requires unlocking secrets.
    public var publicKey: PublicKey // derived at import; display without unlocking secrets
    /// wg-quick `Table = off`: install no routes for this tunnel. Absent in older documents, which decode as false.
    public var installsNoRoutes: Bool

    public init(
        addresses: [IPAddressRange], listenPort: UInt16? = nil, mtu: UInt16? = nil,
        dns: [DNSServer] = [], searchDomains: [String] = [], publicKey: PublicKey, installsNoRoutes: Bool = false,
    ) {
        self.addresses = addresses; self.listenPort = listenPort; self.mtu = mtu
        self.dns = dns; self.searchDomains = searchDomains; self.publicKey = publicKey
        self.installsNoRoutes = installsNoRoutes
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        addresses = try c.decode([IPAddressRange].self, forKey: .addresses)
        listenPort = try c.decodeIfPresent(UInt16.self, forKey: .listenPort)
        mtu = try c.decodeIfPresent(UInt16.self, forKey: .mtu)
        dns = try c.decode([DNSServer].self, forKey: .dns)
        searchDomains = try c.decode([String].self, forKey: .searchDomains)
        publicKey = try c.decode(PublicKey.self, forKey: .publicKey)
        installsNoRoutes = try c.decodeIfPresent(Bool.self, forKey: .installsNoRoutes) ?? false
    }
}

public struct PeerConfiguration: Codable, Sendable, Hashable, Identifiable {
    public var id: PublicKey {
        publicKey
    }

    public var publicKey: PublicKey
    public var hasPresharedKey: Bool
    public var allowedIPs: [IPAddressRange] // ≤4096
    public var endpoint: Endpoint? // host or literal + port
    public var persistentKeepalive: UInt16?

    public init(
        publicKey: PublicKey, hasPresharedKey: Bool = false, allowedIPs: [IPAddressRange],
        endpoint: Endpoint? = nil, persistentKeepalive: UInt16? = nil,
    ) {
        self.publicKey = publicKey; self.hasPresharedKey = hasPresharedKey; self.allowedIPs = allowedIPs
        self.endpoint = endpoint; self.persistentKeepalive = persistentKeepalive
    }
}
