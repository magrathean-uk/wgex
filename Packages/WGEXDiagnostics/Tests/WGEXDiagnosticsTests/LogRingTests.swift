// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXDiagnostics

private struct LogRingTests {
    @Test
    func `the newest lines across rings are chosen by date before any is redacted`() {
        let first = LogRing(), second = LogRing()
        func date(_ seconds: Double) -> Date {
            Date(timeIntervalSince1970: seconds)
        }
        first.append("three", category: .engine, date: date(3))
        first.append("one", category: .engine, date: date(1))
        second.append("two", category: .daemon, date: date(2))
        var redacted = 0
        let newest = LogRing.newestLines(in: [first, second], since: nil, limit: 2) { redacted += 1; return $0 }
        #expect(newest.lines.map(\.line.message) == ["two", "three"])
        #expect(newest.lines.map(\.ring) == [1, 0])
        #expect(newest.matching == 3 && redacted == 2)
    }

    @Test
    func `wrap retains the newest 4096 entries with timestamps and categories`() {
        let ring = LogRing()
        let date = Date(timeIntervalSince1970: 123)
        for index in 0 ..< 5000 {
            ring.append("line \(index)", category: .dns, date: date)
        }
        let lines = ring.redactedLines(using: Redactor())
        #expect(ring.entryCount == 4096)
        #expect(lines.count == 4096)
        #expect(lines.first?.message == "line 904")
        #expect(lines.last?.message == "line 4999")
        #expect(lines.allSatisfy { $0.date == date && $0.category == "dns" })
    }

    @Test
    func `lines taken keeps counting after the ring wraps and skips what the ring refuses`() {
        let ring = LogRing()
        #expect(ring.linesTaken == 0)
        for index in 0 ..< 5000 {
            ring.append("line \(index)", category: .dns)
        }
        #expect(ring.entryCount == 4096)
        #expect(ring.linesTaken == 5000)
        ring.append(String(repeating: "x", count: LogRing.capacity * LogRing.entryByteCount), category: .app)
        #expect(ring.linesTaken == 5000)
    }

    @Test
    func `a read with a recent cursor redacts only the lines it returns`() {
        let ring = LogRing()
        let start = Date(timeIntervalSince1970: 1000)
        for index in 0 ..< 2000 {
            // Every tenth line spans two chunks.
            let text = "line \(index)" + String(repeating: ".", count: index.isMultiple(of: 10) ? 600 : 0)
            ring.append(text, category: .engine, date: start.addingTimeInterval(Double(index)))
        }
        var redacted = 0
        let recent = ring.recentLines(since: start.addingTimeInterval(1990), limit: 512) { redacted += 1; return $0 }
        #expect(redacted == 10 && recent.matching == 10)
        #expect(recent.lines.first?.message.hasPrefix("line 1990.") == true)
        #expect(recent.lines.first?.message.utf8.count == 609)
        #expect(recent.lines.last?.message == "line 1999")
        redacted = 0
        let bounded = ring.recentLines(since: nil, limit: 20) { redacted += 1; return $0 }
        #expect(redacted == 20 && bounded.matching == 2000)
        #expect(bounded.lines.map { String($0.message.prefix(9)) } == (1980 ..< 2000).map { "line \($0)" })
        #expect(ring.recentLines(using: Redactor(), since: start.addingTimeInterval(9999), limit: 512).lines.isEmpty)
        #expect(ring.recentLines(using: Redactor(), since: nil, limit: 0).lines.isEmpty)
    }

    @Test
    func `continuations reconstruct utf8 and evict whole messages across wrap`() {
        let ring = LogRing()
        let text = String(repeating: ".", count: 510) + "🦊" + String(repeating: ".", count: 600)
        ring.append(text, category: .provider)
        #expect(ring.entryCount == 3)
        #expect(ring.redactedLines(using: Redactor()).first?.message == text)
        for _ in 0 ..< 4094 {
            ring.append("next", category: .app)
        }
        #expect(ring.entryCount == 4094)
        #expect(ring.redactedLines(using: Redactor()).allSatisfy { $0.message == "next" })
        ring.append(text, category: .engine)
        #expect(ring.entryCount == 4096)
        #expect(ring.redactedLines(using: Redactor()).last?.message == text)
    }

    @Test
    func `empty lines survive and oversized messages never expose fragments`() {
        let ring = LogRing()
        ring.append("", category: .app); ring.append("tail", category: .store)
        #expect(ring.redactedLines(using: Redactor()).map(\.message) == ["", "tail"])
        ring.append(String(repeating: "x", count: LogRing.capacity * LogRing.entryByteCount), category: .app)
        #expect(ring.entryCount == 2)
    }

    @Test
    func `concurrent writes retain complete messages`() async {
        let ring = LogRing()
        await withTaskGroup(of: Void.self) { group in
            for _ in 0 ..< 8 {
                group.addTask { for _ in 0 ..< 100 {
                    ring.append(String(repeating: ".", count: 700), category: .xpc)
                } }
            }
        }
        #expect(ring.entryCount == 1600)
        let lines = ring.redactedLines(using: Redactor())
        #expect(lines.count == 800)
        #expect(lines.allSatisfy { $0.message.utf8.count == 700 })
    }
}
