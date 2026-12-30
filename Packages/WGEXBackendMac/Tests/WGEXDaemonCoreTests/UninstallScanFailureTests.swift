// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// #223: an uninstall step deletes what its directory scan names, so a scan cut short leaves the step to do again.
@Suite(.timeLimit(.minutes(1)))
private struct UninstallScanFailureTests {
    @Test(arguments: [0, 1])
    func `a profiles scan that fails leaves its step pending and the retry removes every registration`(names: Int) async throws {
        let scan = FailingScan()
        let harness = try ControllerHarness(nextEntry: { scan.next($0) })
        let fixture = CompositionFixture(harness: harness)
        try await fixture.connect()
        _ = try await fixture.installAndStart()
        let profiles = try harness.directory.directory("profiles")
        try profiles.replace("other.json", with: Data("{}".utf8))
        let stored = try profiles.filenames()
        #expect(stored.count > 1)
        let armed = Mutex(true)
        await harness.controller.setUninstallStepHook { step in
            if step == .daemonProfiles, armed.withLock({ value in defer { value = false }; return value }) { scan.arm(after: names) }
        }
        #expect(try await fixture.call(.uninstall(purgeState: false)) == .error(.uninstallFailed(step: .daemonProfiles)))
        #expect(harness.journal.snapshot().uninstall?.pendingStep == .daemonProfiles)
        #expect(try profiles.filenames() == stored)
        #expect(try await fixture.call(.uninstall(purgeState: false)) == .ok)
        #expect(try profiles.filenames().isEmpty)
        #expect(try await harness.registry.ownerUID(for: harness.profile.id) == nil)
        #expect(harness.journal.snapshot().uninstall?.completed == true)
    }
}
