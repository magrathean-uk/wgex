// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// Every request travels in an envelope (02 §5). Secrets never do: they use
/// the separate ``SecretsWireLayout`` argument.
public struct Envelope: Codable, Sendable, Hashable {
    /// Protocol version written by this build. Version 7 adds cutover requests and status to the CAS protocol; version 8 adds
    /// the ADR-030 on-demand requests, the Wi-Fi report and its request event, and on-demand status; version 9 adds the
    /// self-test request and its reply; version 10 adds the wg-quick hook consent requests (``Request/setHooksConsent(profileID:hash:)``,
    /// ``Request/hooksConsent(profileID:)``) and
    /// ``Reply/hooksConsent(_:)``; version 11 adds ``DaemonError/appTooOld``, so an app older than the daemon is told apart from a
    /// daemon below the trusted floor. App and daemon must agree: an envelope of another version is refused.
    ///
    /// The update hand-over crosses versions all the same: a newer app asks an older daemon to step aside in that daemon's own
    /// version (``ProtocolCompatibility/oldestHandoverProtocolVersion``). So the property names of the envelope, the shapes of
    /// ``Request/hello(clientVersion:clientBuild:)``, ``Request/prepareForUpdate``, ``HelloReply`` and ``Reply/ok``, and the
    /// authorisation bytes must keep their encoding for good; a new version may only add to them.
    public static let currentProtocolVersion = 11

    /// Wire protocol version.
    public var protocolVersion: Int
    /// Correlates replies and logs.
    public var requestID: UUID
    /// `AuthorizationExternalForm` bytes for admin-right requests.
    public var authorization: Data?
    /// Optional generation fence for mutations (wire v2). Nil denotes a fresh user intent.
    public var expectedGeneration: Generation?
    /// M04-T37: "unless a cutover trial is armed". The app sets it on a request that would stop an armed trial's tunnel (a
    /// stop, a disarm); while a trial is armed the daemon refuses such a request with
    /// ``DaemonError/cutoverArmed(deadline:trial:)`` and changes nothing. Nil (the CLI, older clients) is unconditional.
    /// Additive optional field: the protocol stays at version 8, an older envelope decodes with nil and an older daemon
    /// ignores it.
    public var unlessCutoverArmed: Bool?
    /// M04-T37 fix round 1: the trial an `abortCutover`, a `confirmCutover` or a self-test is for. The app's End Trial names
    /// the trial its prompt showed; the daemon aborts only that trial while it is armed, and refuses with
    /// ``DaemonError/cutoverTrialChanged`` when it was confirmed, replaced or is gone. The first-connection test names the
    /// trial it tested when it confirms, and any other trial is refused the same way. Nil (the CLI, older clients) means
    /// whatever trial there is. Additive optional field, as above.
    public var onlyCutoverTrial: UUID?
    /// The tunnel a stop hands the intent to: the app sets it on the stop it sends when it switches tunnels. A service that
    /// knows the field keeps its blocking rules throughout the switch when the stopped tunnel's kill switch is in force; one
    /// that does not (an older service) ignores it and stops as it always did. Nil (the CLI, older clients) is an ordinary
    /// stop. Additive optional field, as above: the protocol version stays.
    public var switchingTo: UUID?
    /// The request.
    public var body: Request

    /// Creates an envelope at the current protocol version.
    public init(
        requestID: UUID = UUID(), authorization: Data? = nil, expectedGeneration: Generation? = nil,
        unlessCutoverArmed: Bool? = nil, onlyCutoverTrial: UUID? = nil, switchingTo: UUID? = nil, body: Request,
    ) {
        protocolVersion = Self.currentProtocolVersion
        self.requestID = requestID
        self.authorization = authorization
        self.expectedGeneration = expectedGeneration
        self.unlessCutoverArmed = unlessCutoverArmed
        self.onlyCutoverTrial = onlyCutoverTrial
        self.switchingTo = switchingTo
        self.body = body
    }

    /// Decodes and checks the protocol version.
    public static func decode(_ data: Data) throws(DaemonError) -> Envelope {
        let envelope = try WireCodec.decode(Envelope.self, from: data)
        guard envelope.protocolVersion == currentProtocolVersion else {
            throw .unsupportedProtocolVersion(envelope.protocolVersion)
        }
        return envelope
    }

    /// Binary property-list encoding.
    public func encoded() throws(DaemonError) -> Data {
        try WireCodec.encode(self)
    }
}
