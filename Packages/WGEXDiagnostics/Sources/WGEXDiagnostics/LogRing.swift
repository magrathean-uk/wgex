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
        let chunks = storage.withLock { state in
            (0 ..< state.count).compactMap { state.slots[(state.head + $0) % Self.capacity] }
        }
        // Every chunk of a message carries the message's date and category.
        let matching = chunks.filter { chunk in (since.map { chunk.date >= $0 } ?? true) && chunk.category != excluded }
        let starts = matching.indices.filter { matching[$0].bytes.first == 0 }
        let kept = starts.suffix(max(0, limit))
        let lines = kept.enumerated().map { offset, start -> RedactedLine in
            let end = kept.dropFirst(offset + 1).first ?? matching.endIndex
            let bytes = matching[start ..< end].flatMap { $0.bytes.dropFirst() }
            return RedactedLine(
                date: matching[start].date,
                category: matching[start].category.rawValue,
                message: redact(String(decoding: bytes, as: UTF8.self)),
            )
        }
        return (lines, starts.count)
    }
}
