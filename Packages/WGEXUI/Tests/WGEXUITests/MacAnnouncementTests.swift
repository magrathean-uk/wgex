// SPDX-License-Identifier: MIT

import Testing
import WGEXCore
import WGEXUI

private struct MacAnnouncementTests {
    @Test func `verdict changes announce atomically without repeating age or traffic updates`() throws {
        var announcements = AccessibilityAnnouncementState()
        let protected = try #require(PresentationCases.all.first { $0.expected == .protected }?.presentation)
        let unknown = try #require(PresentationCases.all.first { $0.expected == .unknown }?.presentation)
        #expect(announcements.messages(presentation: protected, toast: nil).isEmpty)
        #expect(announcements.messages(presentation: protected, toast: nil).isEmpty)
        #expect(announcements.messages(presentation: unknown, toast: nil) == [unknown.accessibilityLabel])
        #expect(announcements.messages(presentation: unknown, toast: nil).isEmpty)
    }

    /// The label carries the handshake age and the traffic, so samples with one verdict read differently and stay silent.
    @Test func `a changing age or traffic under one verdict is not announced`() throws {
        var announcements = AccessibilityAnnouncementState()
        let samples = [(18.0, 0.0), (240.0, 0.0), (240.0, 2400.0)].map { age, rate in
            let health = PresentationCases.health(.healthy, handshakeAge: age, rate: rate)
            let status = PresentationCases.status(.active(PresentationCases.generation), .protected, health: health)
            return ProtectionPresentation(status: status, context: PresentationCases.context())
        }
        try #require(samples.allSatisfy { $0.verdict == .protected })
        try #require(Set(samples.map(\.accessibilityLabel)).count == samples.count)
        for sample in samples {
            #expect(announcements.messages(presentation: sample, toast: nil).isEmpty)
        }
        let unknown = ProtectionPresentation(
            status: PresentationCases.status(.active(PresentationCases.generation), .unknown), context: PresentationCases.context(),
        )
        #expect(announcements.messages(presentation: unknown, toast: nil) == [unknown.accessibilityLabel])
    }

    @Test func `a toast announces once and the same message can announce after dismissal`() {
        var announcements = AccessibilityAnnouncementState()
        let presentation = ProtectionPresentation.inactive(activeTunnel: "Home")
        #expect(announcements.messages(presentation: presentation, toast: "Fixture message") == ["Fixture message"])
        #expect(announcements.messages(presentation: presentation, toast: "Fixture message").isEmpty)
        #expect(announcements.messages(presentation: presentation, toast: nil).isEmpty)
        #expect(announcements.messages(presentation: presentation, toast: "Fixture message") == ["Fixture message"])
    }
}
