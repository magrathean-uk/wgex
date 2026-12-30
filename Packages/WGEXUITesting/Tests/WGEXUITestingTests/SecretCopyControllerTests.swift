// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXTesting
import WGEXUI
import WGEXUITesting

private struct SecretCopyControllerTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let placeholder = "test-placeholder-value"

    private func controller(_ policy: SecretCopyPolicy, _ pasteboard: FakeSecretPasteboard, _ clock: FakeClock) -> SecretCopyController {
        let now = now
        return SecretCopyController(policy: policy, pasteboard: pasteboard, clock: clock, now: { now })
    }

    @Test
    func `macOS clears the pasteboard after 60 seconds`() async throws {
        let pasteboard = FakeSecretPasteboard()
        let clock = FakeClock()
        let copier = controller(.mac, pasteboard, clock)
        #expect(copier.copy(placeholder) == .copied(expiresAt: now.addingTimeInterval(60)))
        #expect(pasteboard.contents == placeholder)
        #expect(pasteboard.lastOptions == SecretPasteboardOptions(localOnly: true, expiresAt: nil))
        try await clock.waitForSleepers(1)
        // A due sleeper leaves the clock at once, before its task runs, so the count tells when the clear is set for.
        clock.advance(by: .seconds(59))
        #expect(clock.sleeperCount == 1)
        #expect(pasteboard.contents == placeholder)
        clock.advance(by: .seconds(1))
        #expect(clock.sleeperCount == 0)
        await copier.scheduledClear?.value
        #expect(pasteboard.contents == nil)
        #expect(pasteboard.clearCount == 1)
    }

    @Test
    func `macOS still clears after the editor closes`() async throws {
        let clock = FakeClock()
        var pasteboard: FakeSecretPasteboard? = FakeSecretPasteboard()
        weak let observed = pasteboard
        var copier: SecretCopyController? = try controller(.mac, #require(pasteboard), clock)
        copier?.copy(placeholder)
        let clear = copier?.scheduledClear
        try await clock.waitForSleepers(1)
        copier = nil
        pasteboard = nil
        let held = observed
        #expect(held != nil)
        clock.advance(by: .seconds(60))
        await clear?.value
        #expect(held?.contents == nil)
        #expect(held?.clearCount == 1)
    }

    @Test
    func `quitting clears a copied key at once, and only while it is still on the pasteboard`() {
        let pasteboard = FakeSecretPasteboard()
        let copier = controller(.mac, pasteboard, FakeClock())
        copier.copy(placeholder)
        SecretCopyController.clearPendingCopy()
        #expect(pasteboard.contents == nil && pasteboard.clearCount == 1)
        SecretCopyController.clearPendingCopy()
        #expect(pasteboard.clearCount == 1)
        copier.copy(placeholder)
        pasteboard.simulateOtherCopy("something else")
        SecretCopyController.clearPendingCopy()
        #expect(pasteboard.contents == "something else")
        copier.cancelScheduledClear()
    }

    @Test
    func `macOS leaves a newer copy alone`() async throws {
        let pasteboard = FakeSecretPasteboard()
        let clock = FakeClock()
        let copier = controller(.mac, pasteboard, clock)
        copier.copy(placeholder)
        try await clock.waitForSleepers(1)
        pasteboard.simulateOtherCopy("something else")
        clock.advance(by: .seconds(60))
        await copier.scheduledClear?.value
        #expect(pasteboard.contents == "something else")
        #expect(pasteboard.clearCount == 0)
    }

    @Test
    func `a second copy restarts the 60 seconds`() async throws {
        let pasteboard = FakeSecretPasteboard()
        let clock = FakeClock()
        let copier = controller(.mac, pasteboard, clock)
        copier.copy(placeholder)
        try await clock.waitForSleepers(1)
        clock.advance(by: .seconds(30))
        copier.copy(placeholder)
        try await clock.waitForSleepers(1)
        clock.advance(by: .seconds(30))
        #expect(clock.sleeperCount == 1)
        #expect(pasteboard.contents == placeholder)
        clock.advance(by: .seconds(29))
        #expect(clock.sleeperCount == 1)
        clock.advance(by: .seconds(1))
        #expect(clock.sleeperCount == 0)
        await copier.scheduledClear?.value
        #expect(pasteboard.contents == nil)
        #expect(pasteboard.clearCount == 1)
    }

    @Test
    func `iOS writes local-only with a 60 second system expiry`() {
        let pasteboard = FakeSecretPasteboard()
        let clock = FakeClock()
        let copier = controller(.iOS, pasteboard, clock)
        #expect(copier.copy(placeholder) == .copied(expiresAt: now.addingTimeInterval(60)))
        #expect(pasteboard.lastOptions == SecretPasteboardOptions(localOnly: true, expiresAt: now.addingTimeInterval(60)))
        #expect(copier.scheduledClear == nil)
        #expect(clock.sleeperCount == 0)
    }

    @Test
    func `tvOS and missing secrets copy nothing`() {
        let pasteboard = FakeSecretPasteboard()
        let clock = FakeClock()
        let television = controller(.tvOS, pasteboard, clock)
        #expect(!television.isAvailable)
        #expect(television.copy(placeholder) == .unavailable)
        let phone = controller(.iOS, pasteboard, clock)
        #expect(phone.copy(nil) == .nothingToCopy)
        #expect(phone.copy("") == .nothingToCopy)
        #expect(pasteboard.changeCount == 0)
        for outcome in [SecretCopyOutcome.copied(expiresAt: now), .unavailable, .nothingToCopy] {
            #expect(!outcome.message.isEmpty)
        }
    }
}
