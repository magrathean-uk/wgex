// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Darwin
import Foundation
import Network
import Synchronization
import WGEXUI

/// The first-connect self-test's real probes. No interface is chosen: the runner asks only for addresses inside the tunnel's
/// routes; nothing uses a system proxy. Nothing is logged: the host and answers never leave this type. Only
/// captive.apple.com is contacted, the host the Mac test uses and the system already contacts for captive-portal detection.
internal nonisolated struct SystemSelfTestProbes: IOSSelfTestProbing {
    internal func resolve(host: String, server: String, timeout: Duration) async -> IOSSelfTestProbeOutcome {
        guard let address = Self.endpointHost(server),
              let query = IOSSelfTestDNS.query(host: host, id: UInt16.random(in: .min ... .max))
        else { return .noAnswer }
        let connection = ProbeConnection(host: address, port: 53, parameters: Self.parameters(.udp))
        defer { connection.cancel() }
        guard await connection.ready(timeout: timeout) else { return connection.timedOut ? .timedOut : .noAnswer }
        guard await connection.send(Data(query)) else { return .noAnswer }
        guard let bytes = await connection.receive(maximum: 4096, timeout: timeout) else {
            return connection.timedOut ? .timedOut : .noAnswer
        }
        return IOSSelfTestDNS.isReply([UInt8](bytes), to: query) ? .success : .noAnswer
    }

    internal func addresses(host: String, timeout: Duration) async -> [String] {
        let (answers, continuation) = AsyncStream.makeStream(of: [String].self)
        DispatchQueue.global().async {
            continuation.yield(Self.ipv4Addresses(host))
            continuation.finish()
        }
        let seconds = Double(timeout.components.seconds) + Double(timeout.components.attoseconds) / 1e18
        DispatchQueue.global().asyncAfter(deadline: .now() + seconds) { continuation.finish() }
        // The first answer; none when the time runs out or the test is cancelled.
        return await answers.first { _ in true } ?? []
    }

    /// Connects by address, so neither the address family nor the route is left to chance; the system validates the
    /// certificate for the host name.
    internal func head(host: String, address: String, timeout: Duration) async -> IOSSelfTestProbeOutcome {
        guard let literal = IPv4Address(address) else { return .noAnswer }
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, host)
        let parameters = Self.parameters(NWParameters(tls: tls, tcp: NWProtocolTCP.Options()))
        let connection = ProbeConnection(host: .ipv4(literal), port: 443, parameters: parameters)
        defer { connection.cancel() }
        guard await connection.ready(timeout: timeout) else { return connection.timedOut ? .timedOut : .noAnswer }
        let request = "HEAD / HTTP/1.1\r\nHost: \(host)\r\nConnection: close\r\n\r\n"
        guard await connection.send(Data(request.utf8)) else { return .noAnswer }
        // The stream may deliver the status line in pieces: wait for the whole prefix.
        let prefix = Data("HTTP/".utf8)
        guard let bytes = await connection.receive(minimum: prefix.count, maximum: 512, timeout: timeout) else {
            return connection.timedOut ? .timedOut : .noAnswer
        }
        // Any HTTP status line is a pass.
        return bytes.starts(with: prefix) ? .success : .noAnswer
    }

    internal func nudge(address: String) async {
        guard let target = Self.endpointHost(address) else { return }
        let connection = ProbeConnection(host: target, port: 9, parameters: Self.parameters(.udp))
        defer { connection.cancel() }
        guard await connection.ready(timeout: .seconds(3)) else { return }
        _ = await connection.send(Data([0]))
    }

    private static func parameters(_ shape: NWParameters) -> NWParameters {
        shape.preferNoProxies = true
        return shape
    }

    /// A blocking lookup through the system's resolver, IPv4 only.
    private static func ipv4Addresses(_ host: String) -> [String] {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var list: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &list) == 0, let first = list else { return [] }
        defer { freeaddrinfo(first) }
        return sequence(first: first, next: { $0.pointee.ai_next }).compactMap { entry in
            guard let socketAddress = entry.pointee.ai_addr else { return nil }
            let address = socketAddress.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            return withUnsafeBytes(of: address) { IPv4Address(Data($0)) }?.debugDescription
        }
    }

    private static func endpointHost(_ literal: String) -> NWEndpoint.Host? {
        IPv4Address(literal).map { NWEndpoint.Host.ipv4($0) } ?? IPv6Address(literal).map { NWEndpoint.Host.ipv6($0) }
    }
}

/// One UDP connection with bounded waits; every wait ends at its own timeout and on cancellation.
private final nonisolated class ProbeConnection: Sendable {
    private let connection: NWConnection
    private let expired = Mutex(false)
    private let queue = DispatchQueue(label: "wgex.selftest.probe")

    init(host: NWEndpoint.Host, port: UInt16, parameters: NWParameters) {
        connection = NWConnection(host: host, port: NWEndpoint.Port(rawValue: port) ?? 53, using: parameters)
    }

    var timedOut: Bool { expired.withLock { $0 } }

    func cancel() { connection.cancel() }

    func ready(timeout: Duration) async -> Bool {
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                let once = Once<Bool>(continuation)
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready: once.finish(true)
                    // No route, or a failure: no answer, not a long wait.
                    case .cancelled, .failed, .waiting: once.finish(false)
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

    /// `minimum` applies to a stream; a datagram arrives whole. A stream that ends sooner gives what it had.
    func receive(minimum: Int = 1, maximum: Int, timeout: Duration) async -> Data? {
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Data?, Never>) in
                let once = Once<Data?>(continuation)
                connection.receive(minimumIncompleteLength: minimum, maximumLength: maximum) { data, _, _, error in
                    once.finish(error == nil ? data : nil)
                }
                arm(once, after: timeout, fallback: nil)
            }
        } onCancel: { connection.cancel() }
    }

    private func arm<Value: Sendable>(_ once: Once<Value>, after timeout: Duration, fallback: Value) {
        let parts = timeout.components
        let seconds = Double(parts.seconds) + Double(parts.attoseconds) / 1e18
        queue.asyncAfter(deadline: .now() + seconds) { [self] in
            if once.finish(fallback) { expired.withLock { $0 = true } }
        }
    }
}

/// Resumes a continuation once, whichever answer comes first.
private final nonisolated class Once<Value: Sendable>: Sendable {
    private let continuation: Mutex<CheckedContinuation<Value, Never>?>

    init(_ continuation: CheckedContinuation<Value, Never>) { self.continuation = Mutex(continuation) }

    /// True when this call resumed it.
    @discardableResult
    func finish(_ value: Value) -> Bool {
        guard let taken = continuation.withLock({ current -> CheckedContinuation<Value, Never>? in
            defer { current = nil }
            return current
        }) else { return false }
        taken.resume(returning: value)
        return true
    }
}
