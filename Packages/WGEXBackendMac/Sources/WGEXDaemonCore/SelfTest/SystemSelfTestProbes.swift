// SPDX-License-Identifier: MIT
import Foundation
import Network
import Synchronization

/// The daemon's real probes. Each connection is pinned to the tunnel's utun with `NWParameters.requiredInterface`, which
/// Network.framework implements as the same `IP_BOUND_IF` binding the daemon's resolver sockets use (ADR-011), so a probe
/// leaves through the tunnel or not at all, and is told not to use a system proxy (`preferNoProxies`), which could otherwise
/// carry the HEAD over the underlay and let a broken tunnel pass. Nothing is logged: the host, addresses and answers never
/// leave this type.
///
/// The unit tests reach only the parameters and the status line reader (the rest would need a live utun); the lab run
/// in docs/design/migration.md section 8 does the rest.
public struct SystemSelfTestProbes: SelfTestProbing {
    public init() {}

    /// The three connection shapes the probes use.
    // swiftformat:disable:next redundantInternal
    internal enum Shape {
        case udp
        case tcp
        /// TLS over TCP; the certificate is validated for the host name, not the address the name resolved to.
        case tls(serverName: String)
    }

    /// The parameters of every probe: pinned to `interface` (nil only in tests) and never through a system proxy.
    // swiftformat:disable:next redundantInternal
    internal static func parameters(_ shape: Shape, interface: NWInterface?) -> NWParameters {
        let parameters: NWParameters
        switch shape {
        case .udp: parameters = .udp
        case .tcp: parameters = .tcp
        case let .tls(serverName):
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, serverName)
            parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        }
        parameters.requiredInterface = interface
        parameters.preferNoProxies = true
        return parameters
    }

    public func resolve(host: String, server: String, interfaceIndex: UInt32, timeout: Duration) async -> SelfTestResolution {
        guard let address = Self.endpointHost(server),
              let interface = await Self.interface(index: interfaceIndex),
              let query = try? UnderlayDNSCodec.query(host: host, type: 1, id: UInt16.random(in: .min ... .max))
        else { return .noAnswer }
        let connection = Exchange(NWConnection(host: address, port: 53, using: Self.parameters(.udp, interface: interface)))
        defer { connection.cancel() }
        guard await connection.ready(timeout: timeout) else { return connection.timedOut ? .timedOut : .noAnswer }
        guard await connection.send(Data(query)) else { return .noAnswer }
        guard let bytes = await connection.receive(maximum: 4096, timeout: timeout) else {
            return connection.timedOut ? .timedOut : .noAnswer
        }
        // Any well-formed reply is the round trip; its addresses (a refusal has none) only decide the HEAD.
        guard UnderlayDNSCodec.isReply([UInt8](bytes), to: query) else { return .noAnswer }
        let answer = try? UnderlayDNSCodec.answer([UInt8](bytes), query: query)
        return .addresses(answer?.addresses ?? [])
    }

    public func head(host: String, address: String, interfaceIndex: UInt32, timeout: Duration) async -> SelfTestProbeOutcome {
        guard let literal = IPv4Address(address), let interface = await Self.interface(index: interfaceIndex) else { return .noAnswer }
        let parameters = Self.parameters(.tls(serverName: host), interface: interface)
        let connection = Exchange(NWConnection(host: .ipv4(literal), port: 443, using: parameters))
        defer { connection.cancel() }
        guard await connection.ready(timeout: timeout) else { return connection.timedOut ? .timedOut : .noAnswer }
        let request = "HEAD / HTTP/1.1\r\nHost: \(host)\r\nConnection: close\r\n\r\n"
        guard await connection.send(Data(request.utf8)) else { return .noAnswer }
        // One deadline for the whole line, however many pieces it arrives in.
        let deadline = ContinuousClock.now + timeout
        let answered = await Self.readStatusLine { maximum in
            await connection.receive(maximum: maximum, timeout: ContinuousClock.now.duration(to: deadline))
        }
        if answered { return .success }
        return connection.timedOut ? .timedOut : .noAnswer
    }

    /// Whether the stream starts with a whole HTTP status line, with any status code. TCP may cut the line anywhere,
    /// so pieces are collected until the line feed. `receive` takes the most bytes wanted and returns nil when no more
    /// will come.
    // swiftformat:disable:next redundantInternal
    internal static func readStatusLine(receive: (Int) async -> Data?) async -> Bool {
        let limit = 512
        var bytes: [UInt8] = []
        while bytes.count < limit, !Task.isCancelled {
            guard let chunk = await receive(limit - bytes.count), !chunk.isEmpty else { return false }
            bytes.append(contentsOf: chunk)
            if let end = bytes.firstIndex(of: UInt8(ascii: "\n")) { return isStatusLine(bytes[..<end]) }
        }
        return false
    }

    /// `HTTP/1.1 204 No Content`: the version, a space, three digits, then a space or the end of the line.
    private static func isStatusLine(_ line: ArraySlice<UInt8>) -> Bool {
        let text = String(decoding: line.last == UInt8(ascii: "\r") ? line.dropLast() : line, as: UTF8.self)
        return text.wholeMatch(of: #/HTTP/[0-9]\.[0-9] [0-9]{3}( .*)?/#) != nil
    }

    public func tcpConnect(address: String, port: UInt16, interfaceIndex: UInt32, timeout: Duration) async -> SelfTestProbeOutcome {
        guard let target = Self.endpointHost(address),
              let port = NWEndpoint.Port(rawValue: port), let interface = await Self.interface(index: interfaceIndex)
        else { return .noAnswer }
        let connection = Exchange(NWConnection(host: target, port: port, using: Self.parameters(.tcp, interface: interface)))
        defer { connection.cancel() }
        if await connection.ready(timeout: timeout) { return .success }
        if connection.wasRefused { return .refused }
        return connection.timedOut ? .timedOut : .noAnswer
    }

    public func sendDatagram(to address: String, interfaceIndex: UInt32, timeout: Duration) async {
        guard let target = Self.endpointHost(address), let discard = NWEndpoint.Port(rawValue: 9),
              let interface = await Self.interface(index: interfaceIndex) else { return }
        let connection = Exchange(NWConnection(host: target, port: discard, using: Self.parameters(.udp, interface: interface)))
        defer { connection.cancel() }
        guard await connection.ready(timeout: timeout) else { return }
        _ = await connection.send(Data([0]))
    }

    private static func endpointHost(_ literal: String) -> NWEndpoint.Host? {
        IPv4Address(literal).map { NWEndpoint.Host.ipv4($0) } ?? IPv6Address(literal).map { NWEndpoint.Host.ipv6($0) }
    }

    /// The utun's `NWInterface`, found by index in the first path the monitor reports.
    private static func interface(index: UInt32) async -> NWInterface? {
        let monitor = NWPathMonitor(requiredInterfaceType: .other)
        let found: NWInterface? = await withCheckedContinuation { continuation in
            let once = ResumeOnce<NWInterface?>(continuation)
            monitor.pathUpdateHandler = { path in
                once.finish(path.availableInterfaces.first { UInt32($0.index) == index })
            }
            monitor.start(queue: DispatchQueue(label: "wgex.selftest.path"))
            DispatchQueue.global().asyncAfter(deadline: .now() + 3) { once.finish(nil) }
        }
        monitor.cancel()
        return found
    }
}

/// One connection with bounded waits; every wait ends at its own timeout and on cancellation.
private final class Exchange: Sendable {
    private let connection: NWConnection
    private let expired = Mutex(false)
    private let refused = Mutex(false)
    private let queue = DispatchQueue(label: "wgex.selftest.probe")

    init(_ connection: NWConnection) { self.connection = connection }

    var timedOut: Bool { expired.withLock { $0 } }
    /// The connect was answered with ECONNREFUSED (a reset from the far side).
    var wasRefused: Bool { refused.withLock { $0 } }

    func cancel() { connection.cancel() }

    func ready(timeout: Duration) async -> Bool {
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                let once = ResumeOnce<Bool>(continuation)
                connection.stateUpdateHandler = { [self] state in
                    switch state {
                    case .ready: once.finish(true)
                    case .cancelled: once.finish(false)
                    case let .failed(error): noteRefusal(error); once.finish(false)
                    // No route through the interface: no answer, not a long wait.
                    case let .waiting(error): noteRefusal(error); once.finish(false)
                    default: break
                    }
                }
                connection.start(queue: queue)
                arm(once, after: timeout, fallback: false)
            }
        } onCancel: { connection.cancel() }
    }

    func send(_ data: Data) async -> Bool {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                connection.send(content: data, completion: .contentProcessed { continuation.resume(returning: $0 == nil) })
            }
        } onCancel: { connection.cancel() }
    }

    func receive(maximum: Int, timeout: Duration) async -> Data? {
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Data?, Never>) in
                let once = ResumeOnce<Data?>(continuation)
                connection.receive(minimumIncompleteLength: 1, maximumLength: maximum) { data, _, _, error in
                    once.finish(error == nil ? data : nil)
                }
                arm(once, after: timeout, fallback: nil)
            }
        } onCancel: { connection.cancel() }
    }

    private func noteRefusal(_ error: NWError) {
        if case .posix(.ECONNREFUSED) = error { refused.withLock { $0 = true } }
    }

    private func arm<Value: Sendable>(_ once: ResumeOnce<Value>, after timeout: Duration, fallback: Value) {
        let parts = timeout.components
        let seconds = Double(parts.seconds) + Double(parts.attoseconds) / 1e18
        queue.asyncAfter(deadline: .now() + seconds) { [self] in
            if once.finish(fallback) { expired.withLock { $0 = true } }
        }
    }
}
