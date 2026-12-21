// SPDX-License-Identifier: MIT
import Network
import Testing
@testable import WGEXDaemonCore

/// What can be checked of the real probes without a live utun: the connection parameters every probe is built from.
@Suite(.timeLimit(.minutes(1)))
private struct SelfTestProbeParametersTests {
    @Test(arguments: [
        SystemSelfTestProbes.Shape.udp, .tcp, .tls(serverName: "captive.apple.com"),
    ])
    func `every probe shape refuses system proxies, so none can carry a probe over the underlay`(_ shape: SystemSelfTestProbes.Shape) {
        let parameters = SystemSelfTestProbes.parameters(shape, interface: nil)
        #expect(parameters.preferNoProxies)
    }
}
