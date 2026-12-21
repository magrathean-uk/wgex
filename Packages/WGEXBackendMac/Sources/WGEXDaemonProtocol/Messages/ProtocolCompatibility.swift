// SPDX-License-Identifier: MIT
/// Build compatibility floors are independent of the version of the enclosing app.
///
/// The wire protocol version is an exact match (ADR-030, `Envelope.decode` and the client's hello check): a daemon and a client
/// that disagree on it never exchange another request. Version 9 added the self-test, so a version 9 app refuses a version 8
/// daemon (and the reverse) with `unsupportedProtocolVersion`, which the app shows as a protocol mismatch; the app and the
/// daemon ship in one bundle, so the pair is replaced together. The build floors below do not express that rule, they only
/// reject downgrades among builds that already agree on the protocol version.
public enum ProtocolCompatibility {
    /// The first protocol version that understands ``Request/runSelfTest(deadlineSeconds:)``.
    public static let selfTestProtocolVersion = 9
    /// Oldest daemon build understood among builds speaking the current protocol version.
    public static let minimumDaemonBuild = 1
    /// Oldest client build admitted among builds speaking the current protocol version.
    public static let minimumClientBuild = 1
}
