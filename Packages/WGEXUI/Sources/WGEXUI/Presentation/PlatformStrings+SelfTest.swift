// SPDX-License-Identifier: MIT
import Foundation

/// The first-connect self-test, the first-tunnel kill switch offer and the takeover banner, iPhone and iPad. English only.
/// The test's causes and wording follow the Mac test (docs/design/migration.md 2.6) so both platforms say the same thing.
public nonisolated extension PlatformStrings {
    // MARK: Self-test

    static let selfTestTitle = "Testing your connection"
    static let selfTestRunning = "WGEX checks the handshake, DNS and a small secure web request through the tunnel. This takes up to 2 minutes. Keep WGEX open; the test pauses in the background and starts again when you come back."
    /// The list only points at the tunnel's page, which shows the test itself.
    static let selfTestRunningNote = "Keep WGEX open. Open the tunnel to follow the test."
    static let selfTestFailedNote = "Open the tunnel to see why, and what to check."
    static let selfTestHandshakeRow = "Handshake with the server"
    static let selfTestDNSRow = "DNS lookup through the tunnel"
    static let selfTestTrafficRow = "Secure web request through the tunnel"
    static let selfTestFallbackRow = "Data received from the server"
    static let selfTestWaiting = "Waiting"
    static let selfTestPassed = "Passed"
    static let selfTestFailed = "Failed"
    static let selfTestSkippedNoDNS = "Skipped: no DNS server to test through this tunnel"
    static let selfTestSkippedSplit = "Skipped: split tunnel"
    static let selfTestSkippedNotNeeded = "Skipped: not needed"

    static let selfTestFailedTitle = "The connection test failed"
    static let selfTestDisconnected = "WGEX disconnected. The kill switch stays off, so your traffic is not blocked."
    static let selfTestNotDisconnected = "WGEX could not disconnect the tunnel. Turn it off under VPN in the iOS Settings app."
    static let selfTestDismiss = "Dismiss"

    static let selfTestCauseNoHandshake = "no handshake with the server"
    static let selfTestCauseDNS = "the tunnel's DNS didn't answer"
    static let selfTestCauseNoTraffic = "no traffic came back through the tunnel"
    static let selfTestCauseTimedOut = "the test ran out of time"
    static let selfTestCauseTunnelDown = "the tunnel stopped"

    static func selfTestCause(_ failure: IOSSelfTestFailure) -> String {
        switch failure {
        case .noHandshake: selfTestCauseNoHandshake
        case .dnsNoAnswer: selfTestCauseDNS
        case .noTraffic: selfTestCauseNoTraffic
        case .timedOut: selfTestCauseTimedOut
        case .tunnelDown: selfTestCauseTunnelDown
        }
    }

    /// What the row says for a step's state.
    static func selfTestState(_ state: IOSSelfTestStepState) -> String {
        switch state {
        case .pending: selfTestWaiting
        case .passed: selfTestPassed
        case .failed: selfTestFailed
        case .skipped(.noDNS): selfTestSkippedNoDNS
        case .skipped(.splitTunnel): selfTestSkippedSplit
        case .skipped(.notNeeded): selfTestSkippedNotNeeded
        }
    }

    /// The rows to show: the received-data row only appears when the web request was skipped and it gave the evidence.
    static func selfTestRows(_ progress: IOSSelfTestProgress) -> [(title: String, state: String)] {
        var rows = [
            (selfTestHandshakeRow, selfTestState(progress.handshake)),
            (selfTestDNSRow, selfTestState(progress.dns)),
            (selfTestTrafficRow, selfTestState(progress.traffic)),
        ]
        if progress.traffic == .skipped(.splitTunnel) { rows.append((selfTestFallbackRow, selfTestState(progress.fallback))) }
        return rows
    }

    /// The failure notice: the cause and what WGEX did, then, for tunnels that came from the WireGuard app, the three steps
    /// back to it.
    static func selfTestFailureMessage(_ failure: IOSSelfTestFailure, disconnected: Bool, fromWireGuard: Bool) -> String {
        let lead = "The test failed: \(selfTestCause(failure)). " + (disconnected ? selfTestDisconnected : selfTestNotDisconnected)
        return ([lead] + (fromWireGuard ? migrationReturnGuide : [])).joined(separator: "\n")
    }

    // MARK: First tunnel's kill switch

    static let firstTunnelKillSwitchTitle = "Block traffic if the tunnel drops?"
    static let firstTunnelKillSwitchBody = "The kill switch is optional and off by default. When it is on, traffic that does not use the tunnel is blocked while the tunnel is meant to be up. WGEX saves it for a tunnel only after that tunnel has connected once, so a tunnel that can't connect never blocks your traffic. WGEX then reconnects once to turn the kill switch on. You can change it later under Protection in WGEX."
    static let firstTunnelKillSwitchDone = "Done"

    // MARK: Takeover banner

    static let takeoverTitle = "Another VPN took over"
    static let takeoverAction = "Turn WGEX Back On"
    static let takeoverSwitchNote = "Turning WGEX back on switches the other VPN off."

    /// What happened, by cause, naming the tunnel.
    static func takeoverDetail(_ cause: IOSVPNTakeover.Cause, tunnelName: String) -> String {
        switch cause {
        case .configurationDisabled:
            "Another VPN was turned on and iOS switched WGEX off for \u{201C}\(tunnelName)\u{201D}. Your traffic may not be going through WGEX. \(takeoverSwitchNote)"
        case .droppedForOtherVPN:
            "\u{201C}\(tunnelName)\u{201D} is off and another VPN seems to be on. This is only a hint, and it can be wrong. Your traffic may not be going through WGEX. \(takeoverSwitchNote)"
        }
    }

    static let selfTestCatalogue: [String] = [
        selfTestTitle, selfTestRunning, selfTestRunningNote, selfTestFailedNote, selfTestHandshakeRow, selfTestDNSRow,
        selfTestTrafficRow, selfTestFallbackRow, selfTestWaiting, selfTestPassed, selfTestFailed, selfTestSkippedNoDNS,
        selfTestSkippedSplit, selfTestSkippedNotNeeded,
        selfTestFailedTitle, selfTestDisconnected, selfTestNotDisconnected, selfTestDismiss,
        selfTestCauseNoHandshake, selfTestCauseDNS, selfTestCauseNoTraffic, selfTestCauseTimedOut, selfTestCauseTunnelDown,
        firstTunnelKillSwitchTitle, firstTunnelKillSwitchBody, firstTunnelKillSwitchDone,
        takeoverTitle, takeoverAction, takeoverSwitchNote,
    ]
}
