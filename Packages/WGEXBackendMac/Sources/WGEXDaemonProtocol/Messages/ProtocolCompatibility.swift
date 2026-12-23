// SPDX-License-Identifier: MIT
/// Build compatibility floors are independent of the version of the enclosing app.
///
/// The wire protocol version is an exact match (ADR-030, `Envelope.decode` and the client's hello check): a daemon and a client
/// that disagree on it exchange nothing but the update hand-over. Version 9 added the self-test, so a version 9 app refuses a
/// version 8 daemon (and the reverse) with `unsupportedProtocolVersion`. After an app update the older daemon is still running:
/// the newer app then says `hello` in each older version down to ``oldestHandoverProtocolVersion`` and, once the user has
/// approved the update, sends `prepareForUpdate` in the version the daemon answered. A daemon answers only its own version, so
/// this works from any version whose `hello` and `prepareForUpdate` keep their shape. The build floors below do not express
/// the exact match, they only reject downgrades among builds that already agree on the protocol version.
public enum ProtocolCompatibility {
    /// The first protocol version that understands ``Request/runSelfTest(deadlineSeconds:)``.
    public static let selfTestProtocolVersion = 9
    /// Oldest protocol version in which a newer app asks a running daemon to step aside for an update.
    public static let oldestHandoverProtocolVersion = 7
    /// Oldest daemon build understood among builds speaking the current protocol version.
    public static let minimumDaemonBuild = 1
    /// Oldest client build admitted among builds speaking the current protocol version.
    public static let minimumClientBuild = 1
}
