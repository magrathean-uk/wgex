// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Network
import Synchronization
import WGEXUI

/// The first-connect self-test's real probes. The app's own traffic leaves through the tunnel while the tunnel is on, so no
/// interface is chosen; nothing uses a system proxy. Nothing is logged: the host and answers never leave this type. Only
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

    internal func head(host: String, timeout: Duration) async -> IOSSelfTestProbeOutcome {
        guard let url = URL(string: "https://\(host)/") else { return .noAnswer }
        let seconds = Double(timeout.components.seconds) + Double(timeout.components.attoseconds) / 1e18
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = seconds
        configuration.timeoutIntervalForResource = seconds
        configuration.waitsForConnectivity = false
        // An empty dictionary means no proxy: a proxy could carry the request outside a broken tunnel.
        configuration.connectionProxyDictionary = [:]
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: url)
        request.httpMethod = "HEAD"
        do {
            // Any HTTP status passes; the certificate is validated for the host name by the system.
            let (_, response) = try await session.data(for: request)
            return response is HTTPURLResponse ? .success : .noAnswer
        } catch let error as URLError where error.code == .timedOut {
            return .timedOut
        } catch { return .noAnswer }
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

    func receive(maximum: Int, timeout: Duration) async -> Data? {
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Data?, Never>) in
                let once = Once<Data?>(continuation)
                connection.receive(minimumIncompleteLength: 1, maximumLength: maximum) { data, _, _, error in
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
