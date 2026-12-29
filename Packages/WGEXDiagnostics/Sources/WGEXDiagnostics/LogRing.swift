// SPDX-License-Identifier: MIT
import Foundation
import Synchronization

/// Per-process bounded storage. Raw messages are accessible only to the redactor.
/// A chunk carries a one-byte continuation marker and at most 511 UTF-8 bytes.
/// Overflow evicts entire messages; a truncated secret is never exposed as a new line.
public final class LogRing: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public static let capacity = 4096
    public static let entryByteCount = 512
    public static let process = LogRing()

    public struct RedactedLine: Codable, Sendable, Hashable {
        public let date: Date
        public let category: String
        public let message: String
    }

    private struct Chunk: Sendable {
        let date: Date
        let category: LogCategory
        let bytes: [UInt8]
    }

    /// One stored message, not yet decoded or redacted.
    private struct Message {
        let chunks: ArraySlice<Chunk>
        let date: Date
        let category: LogCategory

        func redacted(by redact: (String) -> String) -> RedactedLine {
            let bytes = chunks.flatMap { $0.bytes.dropFirst() }
            return RedactedLine(date: date, category: category.rawValue, message: redact(String(decoding: bytes, as: UTF8.self)))
        }
    }

    private struct Storage: Sendable {
        var slots: [Chunk?] = Array(repeating: nil, count: LogRing.capacity)
        var head = 0
        var count = 0
        var linesTaken: UInt64 = 0

        mutating func evictMessage() {
            repeat {
                slots[head] = nil
                head = (head + 1) % LogRing.capacity
                count -= 1
            } while count > 0 && slots[head]?.bytes.first == 1
        }
    }

    private let storage = Mutex(Storage())
    public var description: String {
        "<LogRing>"
    }

    public var debugDescription: String {
        description
    }

    public init() {}

    /// Messages larger than the entire ring are dropped, rather than partially retained.
    /// Callers must never deliberately log keys, raw configurations or raw UAPI.
    public func append(_ message: String, category: LogCategory, date: Date = Date()) {
        let bytes = Array(message.utf8)
        let payload = Self.entryByteCount - 1
        let needed = max(1, (bytes.count + payload - 1) / payload)
        guard needed <= Self.capacity else { return }
        storage.withLock { state in
            state.linesTaken &+= 1
            while state.count + needed > Self.capacity {
                state.evictMessage()
            }
            for index in 0 ..< needed {
                let lower = index * payload
                let upper = min(bytes.count, lower + payload)
                let chunk = Chunk(date: date, category: category, bytes: [index == 0 ? 0 : 1] + bytes[lower ..< upper])
                state.slots[(state.head + state.count) % Self.capacity] = chunk
                state.count += 1
            }
        }
    }

    public var entryCount: Int {
        storage.withLock { $0.count }
    }

    /// How many messages the ring has taken since it was made: a count only, never content. Eviction does not lower it, so a
    /// reader that sees it pass `capacity` knows the ring has wrapped. A message too large for the ring is not taken.
    public var linesTaken: UInt64 {
        storage.withLock { $0.linesTaken }
    }

    /// Every line, oldest first. Ownership and per-uid filtering belong to the daemon before export.
    public func redactedLines(using redactor: Redactor) -> [RedactedLine] {
        recentLines(using: redactor, since: nil, limit: Self.capacity).lines
    }

    /// The newest `limit` lines not older than `since`, oldest first, and how many lines matched `since` before that limit.
    /// Only the returned lines are redacted: redaction is the expensive part, and a client polls with a recent `since`.
    /// Lines of the `excluded` category neither return nor count.
    public func recentLines(
        using redactor: Redactor, since: Date?, limit: Int, excluding excluded: LogCategory? = nil,
    ) -> (lines: [RedactedLine], matching: Int) {
        recentLines(since: since, limit: limit, excluding: excluded) { redactor.redact($0) }
    }

    /// Snapshots atomically, reassembles bytes before UTF-8 decoding, then redacts. Package access only lets a test count redactions.
    package func recentLines(
        since: Date?, limit: Int, excluding excluded: LogCategory? = nil, redact: (String) -> String,
    ) -> (lines: [RedactedLine], matching: Int) {
        let messages = messages(since: since, excluding: excluded)
        return (messages.suffix(max(0, limit)).map { $0.redacted(by: redact) }, messages.count)
    }

    /// The newest `limit` lines by date across `rings`, oldest first, each with the index of its ring; lines of one date keep
    /// ring and append order. Only the returned lines are redacted.
    public static func newestLines(
        in rings: [LogRing], using redactor: Redactor, since: Date?, limit: Int, excluding excluded: LogCategory? = nil,
    ) -> (lines: [(ring: Int, line: RedactedLine)], matching: Int) {
        newestLines(in: rings, since: since, limit: limit, excluding: excluded) { redactor.redact($0) }
    }

    /// Package access only lets a test count redactions.
    package static func newestLines(
        in rings: [LogRing], since: Date?, limit: Int, excluding excluded: LogCategory? = nil, redact: (String) -> String,
    ) -> (lines: [(ring: Int, line: RedactedLine)], matching: Int) {
        var all: [(ring: Int, order: Int, message: Message)] = []
        for (ring, source) in rings.enumerated() {
            for (order, message) in source.messages(since: since, excluding: excluded).enumerated() {
                all.append((ring, order, message))
            }
        }
        all.sort { ($0.message.date, $0.ring, $0.order) < ($1.message.date, $1.ring, $1.order) }
        return (all.suffix(max(0, limit)).map { (ring: $0.ring, line: $0.message.redacted(by: redact)) }, all.count)
    }

    /// Snapshots atomically; the messages from `since` on, in append order.
    private func messages(since: Date?, excluding excluded: LogCategory?) -> [Message] {
        let chunks = storage.withLock { state in
            (0 ..< state.count).compactMap { state.slots[(state.head + $0) % Self.capacity] }
        }
        // Every chunk of a message carries the message's date and category.
        let matching = chunks.filter { chunk in (since.map { chunk.date >= $0 } ?? true) && chunk.category != excluded }
        let starts = matching.indices.filter { matching[$0].bytes.first == 0 }
        return starts.enumerated().map { offset, start in
            let end = offset + 1 < starts.count ? starts[offset + 1] : matching.endIndex
            return Message(chunks: matching[start ..< end], date: matching[start].date, category: matching[start].category)
        }
    }
}
