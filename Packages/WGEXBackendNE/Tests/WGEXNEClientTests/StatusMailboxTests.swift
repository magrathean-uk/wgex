// SPDX-License-Identifier: MIT

import Foundation
import Testing
@testable import WGEXNEClient

/// A reader that is behind still learns each manager's latest status.
@MainActor
@Suite(.timeLimit(.minutes(1)))
private struct StatusMailboxTests {
    private let managers = (0 ..< 65).map { _ in UUID() }

    /// One report of every manager, as the adapter makes on each notification.
    private func report(_ mailbox: StatusMailbox, first: VPNStatus, sequence: inout UInt64) {
        for (index, manager) in managers.enumerated() {
            sequence += 1
            mailbox.put(VPNStatusEvent(managerID: manager, sequence: sequence, status: index == 0 ? first : .disconnected))
        }
    }

    private func drain(_ mailbox: StatusMailbox, count: Int) async -> [VPNStatusEvent] {
        var events: [VPNStatusEvent] = []
        while events.count < count, let event = await mailbox.next() {
            events.append(event)
        }
        return events
    }

    @Test
    func `repeats of many managers never push out one manager's changes`() async {
        let mailbox = StatusMailbox()
        var sequence: UInt64 = 0
        for status in [VPNStatus.connected, .disconnected, .connecting] {
            report(mailbox, first: status, sequence: &sequence)
            report(mailbox, first: status, sequence: &sequence)
        }
        let events = await drain(mailbox, count: managers.count + 2)
        #expect(events.filter { $0.managerID == managers[0] }.map(\.status) == [.connected, .disconnected, .connecting])
        #expect(Set(events.map(\.managerID)) == Set(managers))
        // Nothing else waits: what comes next is what is put now.
        mailbox.put(VPNStatusEvent(managerID: managers[1], sequence: sequence + 1, status: .connected))
        #expect(await mailbox.next()?.sequence == sequence + 1)
    }

    @Test
    func `a manager that keeps changing holds a bounded number of events, its latest included`() async {
        let mailbox = StatusMailbox()
        for sequence in 1 ... 100 {
            let status: VPNStatus = sequence.isMultiple(of: 2) ? .disconnected : .connecting
            mailbox.put(VPNStatusEvent(managerID: managers[0], sequence: UInt64(sequence), status: status))
        }
        let events = await drain(mailbox, count: StatusMailbox.changeLimit)
        #expect(events.map(\.sequence) == Array(93 ... 100))
    }

    @Test
    func `cancelling the reader ends the stream`() async {
        let mailbox = StatusMailbox()
        let reader = Task { @MainActor in
            for await _ in mailbox.stream() {}
        }
        await Task.yield()
        reader.cancel()
        await reader.value
    }
}
