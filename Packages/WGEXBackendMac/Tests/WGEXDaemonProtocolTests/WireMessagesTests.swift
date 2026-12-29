// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXDaemonProtocol

/// At least one request of every kind.
package enum RequestSamples {
    private static let profileID = UUID()

    package static let all: [Request] = [
        .hello(clientVersion: "0.1", clientBuild: 1),
        .installProfile(DaemonProfile(profile: TunnelProfile(name: "Lab"), revision: 3)),
        .installProfileCAS(TunnelProfile(name: "CAS"), expectedRevision: nil),
        .profileRevision(profileID),
        .protectionReasons,
        .removeProfile(profileID, purgeSecrets: true),
        .startIntent(profileID: profileID, transport: nil, hasSecrets: true),
        .startIntent(profileID: profileID, transport: TransportID(), hasSecrets: false),
        .startCutover(profileID: profileID, confirmWithin: 600, hasSecrets: true), .confirmCutover, .abortCutover,
        .stop(profileID: profileID, reason: .userRequested),
        .selectTransport(profileID: profileID, transport: TransportID()),
        .setGlobalSettings(.defaults),
        .openCaptiveWindow(seconds: 300),
        .closeCaptiveWindow,
        .extendCaptiveWindow(seconds: 60),
        .subscribeEvents(includeLogs: true),
        .stopCurrent(reason: .userRequested),
        .setStartBeforeLoginIntent(profileID: profileID, enabled: true),
        .secureInstallStatus, .performSecureInstall, .status, .statusTelemetry,
        .statistics,
        .logs(since: Date(timeIntervalSince1970: 10), limit: 50),
        .diagnostics(DiagnosticsRequest(includeLogs: true, since: nil, profileIDs: [profileID])),
        .prepareForUpdate,
        .uninstall(purgeState: false),
        .armOnDemand(profileID: profileID, hasSecrets: true),
        .disarmOnDemand(profileID: profileID),
        .reportWiFiNetwork(WiFiObservation(interfaceName: "en0", reading: .ssid("Home"), observedAtContinuous: 12)),
        .quiesceForUnregister(seconds: 15),
        .runSelfTest(deadlineSeconds: 120),
        .setHooksConsent(profileID: UUID(), hash: "00"),
        .hooksConsent(profileID: UUID()),
    ]
}

private struct WireMessagesTests {
    @Test(arguments: RequestSamples.all)
    func `every request round-trips in an envelope`(request: Request) throws {
        let envelope = Envelope(authorization: Data([1, 2, 3]), expectedGeneration: Generation(rawValue: 9), body: request)
        let data = try envelope.encoded()
        #expect(data.starts(with: Data("bplist".utf8)))
        #expect(try Envelope.decode(data) == envelope)
    }

    @Test
    func `the current decoder refuses a protocol six envelope`() {
        #expect(Envelope.currentProtocolVersion == 11)
        var previous = Envelope(body: .status)
        previous.protocolVersion = 6
        #expect(throws: DaemonError.unsupportedProtocolVersion(6)) { _ = try Envelope.decode(previous.encoded()) }
    }

    /// The envelope as protocol 8 wrote it before M04-T37, without the trial condition.
    private struct EnvelopeBeforeTrialGuard: Codable, Equatable {
        var protocolVersion: Int
        var requestID: UUID
        var authorization: Data?
        var expectedGeneration: Generation?
        var body: Request
    }

    /// M04-T37: the trial condition is additive. It round-trips when set; an envelope without it (the CLI, an older client)
    /// decodes as unconditional at the same protocol version; an older daemon decodes an envelope that carries it.
    @Test
    func `the trial condition is an optional field at the same protocol version`() throws {
        let stop = Request.stopCurrent(reason: .userRequested)
        let guarded = Envelope(unlessCutoverArmed: true, body: stop)
        #expect(try Envelope.decode(guarded.encoded()) == guarded)
        #expect(try Envelope.decode(guarded.encoded()).unlessCutoverArmed == true)
        let older = EnvelopeBeforeTrialGuard(
            protocolVersion: Envelope.currentProtocolVersion, requestID: UUID(), authorization: nil, expectedGeneration: nil, body: stop,
        )
        let decoded = try Envelope.decode(WireCodec.encode(older))
        #expect(decoded.unlessCutoverArmed == nil)
        #expect(decoded.body == stop && decoded.requestID == older.requestID)
        let read = try WireCodec.decode(EnvelopeBeforeTrialGuard.self, from: guarded.encoded())
        #expect(read.body == stop && read.protocolVersion == Envelope.currentProtocolVersion)
        #expect(try Envelope.decode(Envelope(body: stop).encoded()).unlessCutoverArmed == nil)
        // Fix round 1: End Trial's trial name is optional in the same way; the older envelope reads as unnamed.
        let trial = UUID()
        let named = Envelope(onlyCutoverTrial: trial, body: .abortCutover)
        #expect(try Envelope.decode(named.encoded()).onlyCutoverTrial == trial)
        #expect(decoded.onlyCutoverTrial == nil)
        #expect(try WireCodec.decode(EnvelopeBeforeTrialGuard.self, from: named.encoded()).body == .abortCutover)
    }

    @Test
    func `request kinds cover every row`() {
        #expect(Set(RequestSamples.all.map(\.kind)) == Set(RequestKind.allCases))
    }

    @Test
    func `replies and events round-trip`() throws {
        let replies: [Reply] = [
            .hello(HelloReply(daemonVersion: "0.1", daemonBuild: 1, protocolVersion: 1, minimumClientBuild: 1)),
            .ok,
            .started(Generation(rawValue: 7)),
            .status(.idle),
            .statistics(TunnelStatistics(
                generation: 7,
                sampledAt: Date(timeIntervalSince1970: 1),
                interfaceName: "utun9",
                listenPort: nil,
                peers: [],
            )),
            .logs([RedactedLogLine(date: Date(timeIntervalSince1970: 2), category: "daemon", message: "started", profileID: nil)]),
            .diagnostics(DiagnosticsBundle(createdAt: Date(timeIntervalSince1970: 3), archive: Data([0x50, 0x4B]))),
            .selfTestResult(SelfTestResult(
                handshake: .passed, dns: .notApplicable(.noDNS), traffic: .notApplicable(.splitTunnel), fallback: .failed(.timedOut),
                elapsedSeconds: 120, disconnected: true,
            )),
            .selfTestResult(SelfTestResult(
                handshake: .passed, dns: .passed, traffic: .notApplicable(.noUsableAddress), fallback: .passed, elapsedSeconds: 3,
            )),
            .error(.notAuthorised(.notOwner)),
            .error(.tunnel(.anotherTunnelActive)),
        ]
        for reply in replies {
            #expect(try WireCodec.decode(Reply.self, from: WireCodec.encode(reply)) == reply)
        }
        let events: [Event] = [
            .status(.idle), .needsSecrets(profileID: UUID()),
            .statistics(TunnelStatistics(
                generation: 1,
                sampledAt: Date(timeIntervalSince1970: 0),
                interfaceName: nil,
                listenPort: nil,
                peers: [],
            )),
            .log(RedactedLogLine(date: Date(timeIntervalSince1970: 0), category: "test", message: "redacted", profileID: nil)),
            .wifiNetworkRequested(interfaceName: "en0"),
        ]
        for event in events {
            #expect(try WireCodec.decode(Event.self, from: WireCodec.encode(event)) == event)
        }
    }

    @Test
    func `XML and JSON are refused`() throws {
        let envelope = Envelope(body: .status)
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .xml
        let xml = try encoder.encode(envelope)
        #expect(throws: DaemonError.malformedMessage) { _ = try Envelope.decode(xml) }
        let json = try JSONEncoder().encode(envelope)
        #expect(throws: DaemonError.malformedMessage) { _ = try Envelope.decode(json) }
    }

    @Test
    func `oversized and future messages are refused`() throws {
        let oversized = Data("bplist".utf8) + Data(count: WireCodec.maximumMessageSize)
        #expect(throws: DaemonError.messageTooLarge(oversized.count)) { _ = try Envelope.decode(oversized) }
        var future = Envelope(body: .status)
        future.protocolVersion = Envelope.currentProtocolVersion + 1
        let data = try WireCodec.encode(future)
        #expect(throws: DaemonError.unsupportedProtocolVersion(Envelope.currentProtocolVersion + 1)) { _ = try Envelope.decode(data) }
    }
}
