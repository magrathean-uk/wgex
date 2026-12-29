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

/// The live statistics and their owner.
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

    /// Keeps a fresh sample every second only while a caller's task runs: a view on screen. Callers share one sampling
    /// loop; cancelling the last of them ends it, and the tunnel extension then samples nothing for the app.
    func watchStatistics() async {
        guard !Task.isCancelled else { return }
        statisticsSampling.watchers += 1
        if statisticsSampling.task == nil {
            statisticsSampling.task = Task { await sampleStatistics() }
        }
        do {
            while true {
                try await Task.sleep(for: .seconds(3600))
            }
        } catch {
            // Cancelled: this caller no longer watches.
        }
        statisticsSampling.watchers -= 1
        guard statisticsSampling.watchers == 0 else { return }
        statisticsSampling.task?.cancel()
        statisticsSampling.task = nil
        clearStatistics()
    }

    private func sampleStatistics() async {
        while !Task.isCancelled {
            if backend != nil, let active = activeProfileID, isTunnelOn(active) {
                let epoch = statisticsEpoch
                let sample = try? await readStatistics()
                // A read that outlived its tunnel (a switch, an external start, a restart) or its watchers is dropped.
                if epoch == statisticsEpoch, activeProfileID == active, !Task.isCancelled {
                    statistics = sample
                    statisticsProfileID = sample == nil ? nil : active
                }
            } else {
                clearStatistics()
            }
            do { try await Task.sleep(for: statisticsInterval) }
            catch { break }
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

/// The one sampling loop behind `watchStatistics`, and how many callers keep it running.
internal struct StatisticsSampling {
    internal var watchers = 0
    internal var task: Task<Void, Never>?
}
