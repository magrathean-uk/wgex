// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// Words for phase, health-alongside-protection, report lifecycle and inspectable rows (issues #30, #31, #44). English
/// only. Kept apart from `MacStrings` so the catalogue regression suite of the other workers is untouched.
public nonisolated enum PhaseStrings {
    // MARK: Phase (#30)

    /// Headline for a tunnel that is stopping; the orb and the page word agree with it.
    public static let disconnecting = "Disconnecting"
    /// The page and list word while the tunnel is stopping (matches "Activating…").
    public static let deactivating = StatusWords.deactivating
    public static let stoppingTheTunnel = "Stopping the tunnel"
    public static let protectedWhenLastVerified = "It was protected when last verified"
    /// Supporting duration; omitted when no start was observed.
    public static func runningFor(_ duration: String) -> String {
        "Running for \(duration)"
    }

    // MARK: Health beside a protection state (#30)

    public static func peerNotResponding(_ handshake: String) -> String {
        "The peer is not responding (\(handshake))"
    }

    public static func waitingForThePeer(_ handshake: String) -> String {
        "Waiting for the peer (\(handshake))"
    }

    public static let noNetworkAvailable = "No network is available"

    // MARK: Mac recovery (#30)

    /// The service answers, but what it reports cannot be verified.
    public static let serviceAnswersUnverified = "Background service is answering, but protection is not verified"

    // MARK: Report lifecycle (#31)

    public static let checkingStatus = "Checking status"
    public static let waitingForFirstReport = "Waiting for the first report from the VPN extension"
    public static let statusUpdatesStopped = "Status updates stopped"
    public static let confirmationWithdrawn = "WGEX cannot confirm the connection or its protection until a new report arrives"
    public static let nextStepAfterInterruption = "Check again, or look in Settings > VPN"
    public static func lastReport(_ age: String) -> String {
        "Last report \(age)"
    }

    public static let unattributedFailureTitle = "A tunnel failed"
    public static let reportNamesNoTunnel = "The report does not say which tunnel"

    // MARK: Values (#44)

    /// A configured value the tunnel has not yet been seen using.
    public static let notObservedYet = "Not observed yet"
    public static let savedName = "Name (saved)"
    public static let addressInUse = "Address in use"
    public static let copyFullValue = "Copy full value"
    public static let copy = "Copy"
    public static func andMore(_ first: String, _ count: Int) -> String {
        "\(first) and \(count) more"
    }

    /// A last-known total that is no longer live.
    public static func lastMeasured(_ value: String, ago: String) -> String {
        "\(value), last measured \(ago)"
    }
}
