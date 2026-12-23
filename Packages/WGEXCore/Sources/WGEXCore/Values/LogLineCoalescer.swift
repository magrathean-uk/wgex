// SPDX-License-Identifier: MIT

import Foundation

/// Keeps a failing network from turning into a flood of log lines, in the iPhone extension and in the Mac daemon: the engine
/// logs one error per failed batch, so the same text can arrive hundreds of times a minute. A text is written at once the
/// first time, then at most once per window; the line that ends a window says how many identical lines it stands for. Pure
/// value logic; the caller supplies the time.
public struct LogLineCoalescer: Sendable {
    public static let window: TimeInterval = 10
    /// Distinct texts tracked at once; beyond this a new text is written as it comes, since it cannot be counted.
    public static let capacity = 64

    private struct Entry: Sendable {
        var windowStart: TimeInterval
        var suppressed = 0
    }

    private var entries: [String: Entry] = [:]

    public init() {}

    /// The line to write for `text` at `now`, or nil when it is counted instead.
    public mutating func admit(_ text: String, at now: TimeInterval) -> String? {
        guard var entry = entries[text] else {
            if entries.count >= Self.capacity {
                entries = entries.filter { now - $0.value.windowStart < Self.window || $0.value.suppressed > 0 }
            }
            if entries.count < Self.capacity {
                entries[text] = Entry(windowStart: now)
            }
            return text
        }
        // A clock that was set back starts a new window instead of counting for hours.
        if now >= entry.windowStart, now - entry.windowStart < Self.window {
            entry.suppressed += 1
            entries[text] = entry
            return nil
        }
        entries[text] = Entry(windowStart: now)
        return entry.suppressed == 0 ? text : "\(text) (repeated \(entry.suppressed) more times)"
    }

    /// The summaries still owed when the tunnel ends, so a count is never lost with the session.
    public mutating func drain() -> [String] {
        let owed = entries.compactMap { text, entry in
            entry.suppressed == 0 ? nil : "\(text) (repeated \(entry.suppressed) more times)"
        }
        entries = [:]
        return owed.sorted()
    }
}
