// SPDX-License-Identifier: MIT
#if os(macOS)
    import Foundation
    import Synchronization
    import Testing
    import WGEXCore
    import WGEXDaemonProtocol

    private final class DecodeCounter: Sendable {
        private let value = Mutex(0)

        var count: Int {
            value.withLock { $0 }
        }

        func decode(_ data: Data) throws -> Envelope {
            value.withLock { $0 += 1 }
            return try Envelope.decode(data)
        }
    }

    /// The exported object hands its decoded envelope to the dispatcher; the byte entry point is the reference.
    @Suite(.timeLimit(.minutes(1)))
    private struct DaemonExportDecodeTests {
        private struct Side {
            let dispatcher: DaemonDispatcher
            let export: DaemonExport
            let id: UUID
            let counter: DecodeCounter
        }

        /// Shared by both sides, so that the replies naming a profile can be equal.
        private let profile = UUID(), otherProfile = UUID()

        private func side() async throws -> Side {
            let dispatcher = DaemonDispatcher(
                service: DispatcherService(profile: profile, otherProfile: otherProfile), daemonVersion: "1", daemonBuild: 10,
                minimumClientBuild: 1,
                authorisation: DaemonAuthorisation(isConsoleUser: { _ in true }),
                clock: XPCClock(now: { 0 }, sleep: { try await Task.sleep(for: $0) }),
            )
            let counter = DecodeCounter()
            let id = try await dispatcher.accept(peer: testPeer(), callbacks: .init())
            let export = DaemonExport(
                daemon: dispatcher, accepted: Task<UUID, any Error> { id }, afterUpdateReply: {}, afterReplies: { _ in },
                decodeEnvelope: { try counter.decode($0) },
            )
            return Side(dispatcher: dispatcher, export: export, id: id, counter: counter)
        }

        private func exported(_ request: Request, _ bytes: Data, secrets: Data, on export: DaemonExport) async throws -> Reply {
            let reply = await withCheckedContinuation { (continuation: CheckedContinuation<Data, Never>) in
                let answer: @Sendable (Data) -> Void = { continuation.resume(returning: $0) }
                switch request.kind {
                case .startIntent, .startCutover: export.start(bytes, secrets: secrets, reply: answer)
                case .setStartBeforeLoginIntent: export.setStartBeforeLogin(bytes, secrets: secrets, reply: answer)
                case .subscribeEvents: export.subscribe(bytes, reply: answer)
                case .armOnDemand: export.armOnDemand(bytes, secrets: secrets, reply: answer)
                default: export.send(bytes, reply: answer)
                }
            }
            return try WireCodec.decode(Reply.self, from: reply)
        }

        private func direct(_ request: Request, _ bytes: Data, secrets: Data, on side: Side) async throws -> Reply {
            let carried: Data? = switch request.kind {
            case .startIntent, .startCutover, .setStartBeforeLoginIntent, .armOnDemand: secrets
            default: nil
            }
            let reply = await side.dispatcher.receive(connectionID: side.id, envelope: bytes, secrets: carried)
            return try WireCodec.decode(Reply.self, from: reply)
        }

        /// The time of measurement and the dispatcher's own ID are the fields that two dispatchers cannot agree on.
        private func comparable(_ reply: Reply) -> Reply {
            switch reply {
            case var .hello(hello):
                hello.instanceID = profile
                return .hello(hello)
            case var .status(status):
                status.measuredAt = status.measuredAt.map { _ in .distantPast }
                return .status(status)
            case var .statusTelemetry(telemetry):
                telemetry.status.measuredAt = telemetry.status.measuredAt.map { _ in .distantPast }
                return .statusTelemetry(telemetry)
            default:
                return reply
            }
        }

        private let hello = Request.hello(clientVersion: "1", clientBuild: 10)

        @Test(arguments: RequestSamples.all)
        func `an exported request is decoded once and answered as the byte entry point answers it`(request: Request) async throws {
            let reference = try await side(), subject = try await side()
            for (index, next) in [hello, request].enumerated() {
                let bytes = try Envelope(body: next).encoded()
                let expected = try await direct(next, bytes, secrets: Data([7]), on: reference)
                let actual = try await exported(next, bytes, secrets: Data([7]), on: subject.export)
                #expect(comparable(actual) == comparable(expected), "\(next.kind)")
                #expect(subject.counter.count == index + 1, "\(next.kind)")
            }
        }

        @Test
        func `an oversize payload is refused as the byte entry point refuses it`() async throws {
            let reference = try await side(), subject = try await side()
            let start = Request.startIntent(profileID: UUID(), transport: nil, hasSecrets: true)
            let secrets = Data(count: DaemonDispatcher.maximumPayloadSize + 1)
            let bytes = try Envelope(body: start).encoded()
            let expected = try await direct(start, bytes, secrets: secrets, on: reference)
            #expect(expected == .error(.messageTooLarge(secrets.count)))
            #expect(try await exported(start, bytes, secrets: secrets, on: subject.export) == expected)
        }

        @Test
        func `the rate limit is charged as the byte entry point charges it`() async throws {
            let reference = try await side(), subject = try await side()
            let bytes = try Envelope(body: hello).encoded()
            var expected: [Reply] = [], actual: [Reply] = []
            for _ in 0 ..< 66 {
                try await expected.append(direct(hello, bytes, secrets: Data(), on: reference))
                try await actual.append(exported(hello, bytes, secrets: Data(), on: subject.export))
            }
            #expect(expected.last == .error(.rateLimited))
            #expect(actual.map(comparable) == expected.map(comparable))
        }
    }
#endif
