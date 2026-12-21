// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import NetworkExtension
import Observation
import SwiftUI
import WGEXAppComposition
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI
#if DEBUG || WGEX_LAB_BUILD
    import WGEXTesting
#endif

/// The live statistics subscription and its owner.
internal extension AppModel {
    /// A sample belongs to one running tunnel: its profile and the generation the backend gave that run.
    var statisticsOwner: StatisticsOwner {
        StatisticsOwner(profileID: activeProfileID, generation: status.phase.generation)
    }

    /// An active tunnel change drops the shown sample and in-flight reads, including a switch away and back.
    func noteStatisticsOwner() {
        let owner = statisticsOwner
        guard owner != statisticsOwnerSeen else { return }
        statisticsOwnerSeen = owner
        statisticsEpoch &+= 1
        statistics = nil
        statisticsProfileID = nil
    }

    /// The provider's subscription accepts 2 to 3600 seconds; the detail still reads a fresh sample every second.
    static let statisticsSubscriptionInterval: TimeInterval = 2

    /// Polls only while a caller's task runs: a detail view on screen. Cancellation ends the loop and the subscription.
    /// The subscription is asked for once per tunnel; a rejection is not repeated, and reads go on without it.
    func watchStatistics() async {
        let live = liveStatistics
        var asked: UUID?
        var subscribed = false
        while !Task.isCancelled {
            if backend != nil, let active = activeProfileID, isTunnelOn(active) {
                if asked != active, let live {
                    asked = active
                    do {
                        try await live.startStatistics(interval: Self.statisticsSubscriptionInterval)
                        subscribed = true
                    } catch { /* Rejected or unknown: the source keeps what it had; reads continue. */ }
                }
                let epoch = statisticsEpoch
                let sample = try? await readStatistics()
                // A read that outlived its tunnel (a switch, an external start, a restart) is dropped.
                if epoch == statisticsEpoch, activeProfileID == active, !Task.isCancelled {
                    statistics = sample
                    statisticsProfileID = sample == nil ? nil : active
                }
            } else {
                clearStatistics()
                asked = nil
                if subscribed {
                    subscribed = false
                    await live?.stopStatistics()
                }
            }
            do { try await Task.sleep(for: statisticsInterval) }
            catch { break }
        }
        clearStatistics()
        if subscribed {
            await live?.stopStatistics()
        }
    }

    func clearStatistics() {
        statistics = nil
        statisticsProfileID = nil
    }
}

/// The running tunnel a statistics sample belongs to.
internal struct StatisticsOwner: Equatable {
    internal let profileID: UUID?
    internal let generation: Generation?
}
