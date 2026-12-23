// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXUI

/// #45: a reader's position survives updates, retained and current views are told apart, and long details stay readable.
private struct HistoryReaderTests {
    @Test func `following starts on and an update at the end scrolls`() {
        let follow = HistoryFollow()
        #expect(follow.following)
        #expect(follow.contentChanged())
    }

    @Test func `reading an earlier entry survives every update until the end is reached or Jump to Latest`() {
        var follow = HistoryFollow()
        follow.userScrolled(atEnd: false)
        // Visible and hidden changes alike arrive as content changes; none moves the reader.
        for _ in 0 ..< 5 { #expect(!follow.contentChanged()) }
        #expect(!follow.following)
        follow.userScrolled(atEnd: true)
        #expect(follow.following)
        #expect(follow.contentChanged())
        follow.userScrolled(atEnd: false)
        follow.jumpToLatest()
        #expect(follow.contentChanged())
        follow.userScrolled(atEnd: false)
        follow.reset()
        #expect(follow.following)
    }

    private func event(_ seconds: Double, _ kind: TunnelEvent.Kind = .handshakeCompleted) -> TunnelEvent {
        TunnelEvent(date: Date(timeIntervalSince1970: 1_800_000_000 + seconds), kind: kind, generation: nil)
    }

    @Test func `an event keeps its line id while older events leave the window`() {
        let all = (0 ..< 40).map { event(Double($0)) }
        let before = TunnelEventLines.lines(Array(all.prefix(36)))
        let after = TunnelEventLines.lines(Array(all.prefix(40)))
        #expect(before.count == 32 && after.count == 32)
        let kept = Dictionary(uniqueKeysWithValues: before.map { ($0.date, $0.id) })
        for line in after {
            if let id = kept[line.date] { #expect(line.id == id) }
        }
        #expect(Set(after.map(\.id)).count == after.count)
    }

    @Test func `identical events at one instant get distinct ids`() {
        let lines = TunnelEventLines.lines([event(1), event(1), event(1)])
        #expect(Set(lines.map(\.id)).count == 3)
    }

    @Test func `long event sentences are kept whole in the lines and the saved text`() {
        let line = TunnelEventLines.lines([event(1, .protectionChanged(.protected))]).first
        #expect(line?.sentence == EventDescription.describe(.protectionChanged(.protected)).text)
        let text = TunnelEventLines.text(TunnelEventLines.lines([event(1)]))
        #expect(text.hasPrefix("2027-01-15T08:00:01.000Z Server "))
    }

    @Test func `the notes name the event window and each clock`() {
        #expect(HistoryCopy.eventsNote.contains("\(TunnelStatus.recentEventLimit)"))
        #expect(HistoryCopy.eventsNote.contains("your time zone") && HistoryCopy.eventsNote.contains("UTC"))
        #expect(HistoryCopy.rawNote.contains("UTC"))
        #expect(HistoryCopy.note(raw: true) == HistoryCopy.rawNote)
        #expect(HistoryCopy.deviceNote(raw: true).contains("UTC") && HistoryCopy.deviceNote(raw: false).contains("your time zone"))
        #expect(!HistoryCopy.deviceNote(raw: true).contains("background service"), "iPhone and iPad have none")
        #expect(HistoryCopy.saveNote(raw: false).contains("Events") && HistoryCopy.saveNote(raw: true).contains("Raw"))
        #expect(HistoryCopy.retained(updated: nil) != HistoryCopy.retained(updated: Date(timeIntervalSince1970: 0)))
    }

    #if os(macOS)
        @Test func `the reader sources wrap sentences and follow only through the shared state`() throws {
            let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            let base = root.appending(path: "Packages/WGEXUI/Sources/WGEXUI/Screens")
            let mac = try String(contentsOf: base.appending(path: "Mac/MacLogPage.swift"), encoding: .utf8)
            let ios = try String(contentsOf: base.appending(path: "iOS/IOSLogScreen.swift"), encoding: .utf8)
            #expect(!mac.contains("truncationMode"))
            #expect(!mac.contains("frame(width: 84"))
            #expect(!mac.contains("defaultScrollAnchor"))
            #expect(!mac.contains("onChange(of: model.status.recentEvents)"))
            #expect(mac.contains("historyFollowing($eventsFollow") && mac.contains("$rawFollow"))
            // iOS no longer scrolls on every raw-text change, and reads the text only for the open representation.
            #expect(!ios.contains("onChange(of: model.logText"))
            #expect(ios.contains("showsRaw ? AnyHashable(rawToken) : AnyHashable(eventsToken)"))
        }
    #endif
}

#if os(macOS)
    /// #45: empty, unavailable, retained after failure and current are different states.
    @MainActor
    private struct MacLogFreshnessTests {
        private struct Failure: Error {}

        @Test func `freshness tells empty unavailable retained and current apart`() async {
            let clock = Date(timeIntervalSince1970: 1_800_000_000)
            let line = MacLogLine(date: clock, category: "svc", message: "hello")
            nonisolated(unsafe) var mode = 0
            let log = MacActivityLog(read: { _ in
                switch mode {
                case 0: []
                case 1: [line]
                default: throw Failure()
                }
            }, now: { clock })
            #expect(log.freshness == .empty)
            mode = 2
            await log.refresh()
            #expect(log.freshness == .unavailable)
            mode = 0
            await log.refresh()
            #expect(log.freshness == .empty)
            mode = 1
            await log.refresh()
            #expect(log.freshness == .current(updated: clock))
            mode = 2
            await log.refresh()
            // Lines are kept, and marked as the last good read.
            #expect(log.freshness == .retained(updated: clock))
            #expect(log.buffer.entries.count == 1)
            mode = 1
            await log.refresh()
            #expect(log.freshness == .current(updated: clock))
        }
    }
#endif
