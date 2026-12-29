// SPDX-License-Identifier: MIT
#if os(macOS)
    import Dispatch
    import Foundation
    import Synchronization
    import Testing
    import WGEXCore
    import WGEXDaemonClient
    @testable import WGEXDaemonProtocol

    /// Models Foundation invoking an unannotated, immutable callback once on its own queue.
    private final class LegacyProxyFailure: @unchecked Sendable {
        let handler: (any Error) -> Void
        init(_ handler: @escaping (any Error) -> Void) {
            self.handler = handler
        }

        func fire() {
            handler(DaemonError.disconnected)
        }
    }

    @Suite(.timeLimit(.minutes(1)))
    private struct Guest5ProxyFailureTests {
        @Test
        func `U8 proxy failure from a non actor queue makes doctor report daemonUnavailable`() async {
            let sent = Mutex(false)
            let transport = NSXPCClientTransport(proxyLookup: { handler in
                FailingDaemonProxy(LegacyProxyFailure(handler), sent: { sent.withLock { $0 = true } })
            })
            let client = DaemonClient(transport: transport, clientVersion: "test", clientBuild: 10)
            let cli = WGEXCLICore(client: client, service: InertGuest5Service(), plistExists: { false }, catalog: .empty)
            let result = await cli.run(["doctor", "--json"])
            #expect(result.exitCode == 1)
            #expect(result.output.contains("daemonUnavailable"))
            #expect(sent.withLock { $0 })
            await client.disconnect()
        }
    }

    /// Reports the failure through the error handler and only then replies, with a different refusal. The first result wins,
    /// so a handler that does nothing lets the reply through instead of leaving the hello to time out the same way.
    private final class FailingDaemonProxy: NSObject, WGEXDaemonXPC {
        private let failure: LegacyProxyFailure
        private let sent: @Sendable () -> Void
        init(_ failure: LegacyProxyFailure, sent: @escaping @Sendable () -> Void) {
            self.failure = failure
            self.sent = sent
        }

        func send(_: Data, reply: @escaping @Sendable (Data) -> Void) {
            let late = (try? WireCodec.encode(Reply.error(.downgradeDetected))) ?? Data()
            DispatchQueue.global().async { [failure, sent] in
                sent()
                failure.fire()
                reply(late)
            }
        }

        func start(_: Data, secrets _: Data, reply _: @escaping @Sendable (Data) -> Void) {}
        func setStartBeforeLogin(_: Data, secrets _: Data, reply _: @escaping @Sendable (Data) -> Void) {}
        func subscribe(_: Data, reply _: @escaping @Sendable (Data) -> Void) {}
        func armOnDemand(_: Data, secrets _: Data, reply _: @escaping @Sendable (Data) -> Void) {}
    }

    private struct InertGuest5Service: ServiceControlling {
        var state: AsyncStream<ServiceState> {
            AsyncStream { $0.finish() }
        }

        func register() async throws(ServiceError) {
            throw .hostGuard
        }

        func unregister() async throws(ServiceError) {
            throw .hostGuard
        }

        func openApproval() {}
    }
#endif
