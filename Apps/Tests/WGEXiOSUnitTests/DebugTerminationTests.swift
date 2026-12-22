// SPDX-License-Identifier: MIT

import Testing
@testable import WGEX
import WGEXAppComposition

/// The device sitting names a save point on the command line; a misspelt name must not silently kill or skip a step.
@MainActor
private struct DebugTerminationTests {
    @Test
    func `every save point has a launch name and an unknown one is ignored`() {
        let names: [(String, MobileProfileRepository.SavePoint)] = [
            ("intentWritten", .intentWritten), ("keysStored", .keysStored), ("documentSaved", .documentSaved),
            ("installed", .installed), ("committed", .committed), ("retired", .retired),
            ("deletionIntentWritten", .deletionIntentWritten),
        ]
        for (name, point) in names {
            #expect(DebugTermination.savePoint(arguments: ["WGEX", "-WGEXTerminateAfter", name]) == point)
        }
        #expect(DebugTermination.savePoint(arguments: ["WGEX", "-WGEXTerminateAfter", "installd"]) == nil)
        #expect(DebugTermination.savePoint(arguments: ["WGEX", "-WGEXTerminateAfter"]) == nil)
        #expect(DebugTermination.savePoint(arguments: ["WGEX"]) == nil)
        #expect(DebugTermination.hook(arguments: ["WGEX"]) == nil)
    }
}
