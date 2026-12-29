// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Observation
import WGEXUI

/// What the app shows of the first-connect self-test and of the takeover watch, and what tests may substitute.
@MainActor @Observable
internal final class FirstConnectState {
    /// The kill switch answer at the first tunnel added outside the migration; nil until answered.
    internal var firstTunnelOffer: IOSFirstTunnelOffer?
    /// Tunnels whose chosen kill switch was tried in this launch (see `IOSAppState`).
    internal var killSwitchAttempted: Set<UUID> = []
    /// Whether the list was empty when the stored state was read, recorded with that read (see `IOSAppState`).
    internal var listWasEmptyWhenRead = false
    /// A save asked for before the stored state was read; it is made once the read has finished.
    @ObservationIgnored internal var saveRefusedBeforeRead = false
    /// The self-test while it runs; nil otherwise.
    internal var selfTestProgress: IOSSelfTestProgress?
    /// The tunnel under test while `selfTestProgress` is set.
    internal var selfTestProfileID: UUID?
    /// A failed test, shown until dismissed.
    internal var selfTestFailure: IOSSelfTestFailureNotice?
    /// WGEX's configuration seems replaced by another VPN.
    internal var takeoverNotice: IOSVPNTakeover.Notice?
    /// The probes the self-test sends; tests substitute fakes.
    @ObservationIgnored internal var selfTestProbes: any IOSSelfTestProbing = SystemSelfTestProbes()
    /// Bumped by every run, so a run that was cancelled and is still finishing never clears a newer run's progress.
    @ObservationIgnored internal var selfTestEpoch = 0
    /// The test's budget and retry interval (two minutes and five seconds); tests shorten them.
    @ObservationIgnored internal var selfTestTiming: (budget: Duration, retry: Duration) = (.seconds(120), .seconds(5))
    /// How long the result of Add and Activate waits for a handshake before it says that the server has not answered, and how
    /// often it looks; tests shorten both.
    @ObservationIgnored internal var replyTiming: (limit: Duration, poll: Duration) = (.seconds(15), .seconds(1))
    /// Follows the server's answer for the current result; one at a time.
    @ObservationIgnored internal var replyWatch: Task<Void, Never>?
    /// The shortest time between two reads of the system's configurations by the takeover check; tests shorten it.
    @ObservationIgnored internal var takeoverCoalescing: Duration = .milliseconds(500)
    @ObservationIgnored internal var lastTakeoverRead: ContinuousClock.Instant?
    /// Bumped by every read of the takeover check, so a read that finishes after a newer one began changes nothing.
    @ObservationIgnored internal var takeoverEpoch = 0
    @ObservationIgnored internal var takeoverPending: Task<Void, Never>?
    /// What the takeover check reads instead of the system; tests substitute fixed values.
    @ObservationIgnored internal var takeoverInputs: TakeoverInputs?

    internal init() {}
}

internal extension AppModel {
    var selfTestProgress: IOSSelfTestProgress? { watch.selfTestProgress }
    var selfTestProfileID: UUID? { watch.selfTestProfileID }
    var selfTestFailure: IOSSelfTestFailureNotice? { watch.selfTestFailure }
    var takeoverNotice: IOSVPNTakeover.Notice? { watch.takeoverNotice }
    var selfTestProbes: any IOSSelfTestProbing {
        get { watch.selfTestProbes }
        set { watch.selfTestProbes = newValue }
    }

    var selfTestTiming: (budget: Duration, retry: Duration) {
        get { watch.selfTestTiming }
        set { watch.selfTestTiming = newValue }
    }

    var takeoverInputs: TakeoverInputs {
        get { watch.takeoverInputs ?? (usesFakeBackend ? .none : .system) }
        set { watch.takeoverInputs = newValue }
    }

    var listWasEmptyWhenRead: Bool { watch.listWasEmptyWhenRead }

    var killSwitchAttempted: Set<UUID> {
        get { watch.killSwitchAttempted }
        set { watch.killSwitchAttempted = newValue }
    }

    var firstTunnelOffer: IOSFirstTunnelOffer? {
        get { watch.firstTunnelOffer }
        set { watch.firstTunnelOffer = newValue }
    }
}
