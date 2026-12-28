// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import WGEXDaemonProtocol

/// The fake resolver's two lookup paths: what the tunnel's own DNS answers (nil = silent) and the names asked on the
/// physical network. A test makes the network lie through `HostPorts.answers` while the tunnel tells the truth here.
package final class DNSRecorder: Sendable {
    package struct TunnelQuery: Equatable {
        package let host: String
        package let interfaceIndex: UInt32
        package let servers: [String]
    }

    private struct State {
        var tunnelAnswers: [String]? = ["198.51.100.7"]
        var tunnelQueries: [TunnelQuery] = []
        var physicalLookups: [String] = []
        var networkAnswers: [String: [String]] = [:]
    }

    private let state = Mutex(State())

    package init() {}

    package var tunnelQueries: [TunnelQuery] {
        state.withLock(\.tunnelQueries)
    }

    package var physicalLookups: [String] {
        state.withLock(\.physicalLookups)
    }

    package func setTunnelAnswers(_ values: [String]?) {
        state.withLock { $0.tunnelAnswers = values }
    }

    /// The local network's answer for one name only; every other name gets the ports' common answer.
    package func setNetworkAnswers(_ values: [String], for host: String) {
        state.withLock { $0.networkAnswers[host] = values }
    }

    package func networkAnswer(_ host: String) -> [String]? {
        state.withLock { $0.networkAnswers[host] }
    }

    package func physical(_ host: String) {
        state.withLock { $0.physicalLookups.append(host) }
    }

    package func answerThroughTunnel(_ host: String, _ index: UInt32, _ servers: [String]) throws(DaemonFailure) -> [String] {
        let answers = state.withLock { state in
            state.tunnelQueries.append(TunnelQuery(host: host, interfaceIndex: index, servers: servers))
            return state.tunnelAnswers
        }
        guard let answers else { throw .portNoAnswer }
        return answers
    }
}
