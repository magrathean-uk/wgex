// SPDX-License-Identifier: MIT

/// What to check when the server does not answer, iPhone and iPad. English only. Nothing here contacts anything.
public nonisolated extension PlatformStrings {
    static let serverHelpAction = "What to Check"
    static let serverHelpTitle = "If the server does not answer"
    static let serverHelpAddress = "Server address"
    static let serverHelpNoAddress = "None set"
    static let serverHelpChecks = "Check these"
    static let serverHelpServer = "The server is on, and the address and port above are right."
    static let serverHelpDeviceKey = "The server has a peer with the public key above. Copy it and compare."
    static let serverHelpServerKey = "The server's own public key in this tunnel is right."
    static let serverHelpNetwork = "This network lets UDP through. Try cellular instead of Wi-Fi, or another Wi-Fi network."
    static let serverHelpOtherDevice = "No other device uses the same key at the same time."
    static let serverHelpForwarding = "If the server answers but nothing else works, check that it forwards traffic and that the tunnel's DNS address is right."
    static let serverHelpCopyKey = "Copy Public Key"

    /// A tunnel that is on without a handshake.
    static let noReplyTitle = "No reply from the server yet"
    static let noReplyNote = "The tunnel is on, but the server has not answered since it connected."
    /// The same for a split tunnel that sends nothing by itself, where silence is normal.
    static let noReplyQuietNote = "This tunnel carries only some addresses, so it can stay quiet until something uses one of them."
    static let noReplyTurnOff = "Turn Off"

    /// The checks, in the order they are listed.
    static var serverHelpList: [String] {
        [serverHelpServer, serverHelpDeviceKey, serverHelpServerKey, serverHelpNetwork, serverHelpOtherDevice, serverHelpForwarding]
    }

    static let serverHelpCatalogue: [String] = [
        serverHelpAction, serverHelpTitle, serverHelpAddress, serverHelpNoAddress, serverHelpChecks, serverHelpCopyKey,
        noReplyTitle, noReplyNote, noReplyQuietNote, noReplyTurnOff,
    ] + serverHelpList
}
