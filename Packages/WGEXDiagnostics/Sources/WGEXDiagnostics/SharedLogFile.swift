// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation

/// A bounded log file shared by the app and the tunnel extension (the App Group container at run time).
/// Every message is redacted before it is written, so the file never holds raw key material.
/// Writers serialise on a sibling lock file; eviction removes whole lines only.
/// No method throws: a missing, unwritable or corrupt file yields `false` or fewer lines.
public final class SharedLogFile: Sendable {
    public enum Process: String, Sendable, CaseIterable {
        case app, tunnel
    }

    public struct Entry: Sendable, Hashable {
        public let date: Date
        public let process: Process
        public let message: String
    }

    public static let defaultCapBytes = 256 * 1024
    public static let maxLineBytes = 2048

    public let url: URL
    public let capBytes: Int
    private let lockURL: URL
    private let redactor: Redactor
    /// The system call that takes the bytes; a test replaces it to fail a write as a full disk does.
    private let write: Write

    internal typealias Write = @Sendable (Int32, UnsafeRawPointer, Int) -> Int

    public convenience init(
        directory: URL,
        name: String = "wgex-shared.log",
        capBytes: Int = SharedLogFile.defaultCapBytes,
        redactor: Redactor = Redactor(),
    ) {
        self.init(directory: directory, name: name, capBytes: capBytes, redactor: redactor) { Darwin.write($0, $1, $2) }
    }

    internal init(
        directory: URL,
        name: String = "wgex-shared.log",
        capBytes: Int = SharedLogFile.defaultCapBytes,
        redactor: Redactor = Redactor(),
        write: @escaping Write,
    ) {
        self.write = write
        url = directory.appending(path: name, directoryHint: .notDirectory)
        lockURL = directory.appending(path: name + ".lock", directoryHint: .notDirectory)
        self.capBytes = max(capBytes, Self.maxLineBytes + 64)
        self.redactor = redactor
    }

    /// Redacts, flattens to one line, appends, then evicts the oldest whole lines above the cap.
    @discardableResult
    public func append(_ message: String, process: Process, date: Date = Date()) -> Bool {
        let line = Self.encode(redactor.redact(message), process: process, date: date)
        return withLock {
            let fd = open(url.path, O_WRONLY | O_APPEND | O_CREAT, 0o600)
            guard fd >= 0 else { return false }
            defer { close(fd) }
            // A crash can leave a torn final line. Close it with two raw tabs, which no whole record holds, so that the
            // fragment stays unreadable and only it is lost.
            var prefix = Data()
            var last: UInt8 = 0x0A
            let probe = open(url.path, O_RDONLY)
            if probe >= 0 {
                if lseek(probe, -1, SEEK_END) >= 0, Darwin.read(probe, &last, 1) == 1, last != 0x0A {
                    prefix = Data("\t\t\n".utf8)
                }
                close(probe)
            }
            guard writeAll(fd, prefix + line) else { return false }
            var info = stat()
            if fstat(fd, &info) == 0, Int(info.st_size) > capBytes {
                evict()
            }
            return true
        } ?? false
    }

    /// What a read found, so a caller can tell an empty log from one it could not open.
    public struct Snapshot: Sendable {
        public let entries: [Entry]
        /// Lines that could not be parsed and were left out.
        public let skippedLines: Int
        /// False when the file exists but could not be read; `entries` is then empty and says nothing about the log.
        public let readable: Bool
        public var isPartial: Bool {
            !readable || skippedLines > 0
        }
    }

    /// Valid lines in time order (ties keep file order). Corrupt lines are skipped.
    public func read() -> [Entry] {
        snapshot().entries
    }

    /// Tells one content of the file from another without reading it. Every writer appends or replaces the file, so an equal
    /// version means an unchanged log.
    public struct Version: Sendable, Hashable {
        fileprivate let file: UInt64
        fileprivate let size: Int64
        fileprivate let seconds: Int
        fileprivate let nanoseconds: Int
    }

    /// The version of the file now; nil while there is no file. Takes no lock.
    public var version: Version? {
        var info = stat()
        guard stat(url.path, &info) == 0 else { return nil }
        return Version(
            file: UInt64(info.st_ino), size: Int64(info.st_size),
            seconds: Int(info.st_mtimespec.tv_sec), nanoseconds: Int(info.st_mtimespec.tv_nsec),
        )
    }

    /// A changed log and the version to ask with next time.
    public struct Change: Sendable, Hashable {
        public let entries: [Entry]
        /// Taken before the lines were read, so a line written meanwhile is read the next time. Nil after a read that failed, so
        /// that the next call tries again.
        public let version: Version?
    }

    /// ``read()`` away from the caller's actor, or nil when the file is still at `known`.
    @concurrent
    public func read(changedSince known: Version?) async -> Change? {
        let current = version
        guard current != known else { return nil }
        let found = snapshot()
        return Change(entries: found.entries, version: found.readable ? current : nil)
    }

    /// Like ``read()``, with the facts needed to label a partial result. A file that does not exist yet is readable and empty.
    public func snapshot() -> Snapshot {
        // Without the lock (for example a read-only directory) the file is still read: eviction replaces it by an atomic
        // rename and a torn last line is skipped by the parser.
        let result: Result<Data, any Error> = withLock { Self.load(url) } ?? Self.load(url)
        guard case let .success(data) = result else { return Snapshot(entries: [], skippedLines: 0, readable: false) }
        let parsed = Self.parse(data)
        let entries = parsed.entries.enumerated()
            .sorted { ($0.element.date, $0.offset) < ($1.element.date, $1.offset) }
            .map(\.element)
        return Snapshot(entries: entries, skippedLines: parsed.skipped, readable: true)
    }

    /// UTF-8 text: a UTC timestamp header, then `timestamp [process] message` per line.
    /// A log that could not be read, or had unreadable lines, says so on a `# PARTIAL` line under the header.
    public func export(now: Date = Date()) -> Data {
        let stamp = Date.ISO8601FormatStyle(includingFractionalSeconds: true, timeZone: .gmt)
        let snapshot = snapshot()
        var text = "# WGEX shared log exported \(now.formatted(stamp))\n"
        if !snapshot.readable {
            text += "# PARTIAL: the log file could not be read, so no entries are included\n"
        } else if snapshot.skippedLines > 0 {
            text += snapshot.skippedLines == 1
                ? "# PARTIAL: 1 unreadable line was left out\n"
                : "# PARTIAL: \(snapshot.skippedLines) unreadable lines were left out\n"
        }
        for entry in snapshot.entries {
            text += "\(entry.date.formatted(stamp)) [\(entry.process.rawValue)] \(entry.message)\n"
        }
        return Data(text.utf8)
    }

    private static func load(_ url: URL) -> Result<Data, any Error> {
        do { return try .success(Data(contentsOf: url)) } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return .success(Data())
        } catch { return .failure(error) }
    }

    // MARK: - Internals

    private func withLock<T>(_ body: () -> T) -> T? {
        let lock = open(lockURL.path, O_RDWR | O_CREAT, 0o600)
        guard lock >= 0 else { return nil }
        defer { close(lock) }
        while flock(lock, LOCK_EX) != 0 {
            if errno != EINTR {
                return nil
            }
        }
        defer { flock(lock, LOCK_UN) }
        return body()
    }

    /// Caller holds the lock. Rewrites through a temporary file and an atomic rename.
    private func evict() {
        guard let data = try? Data(contentsOf: url) else { return }
        var lines: [Data] = []
        var start = data.startIndex
        while let end = data[start...].firstIndex(of: 0x0A) {
            lines.append(data[start ... end])
            start = end + 1
        }
        // A trailing fragment without a newline is dropped, as is anything oldest above 3/4 of the cap. The newest line stays
        // even above that mark: a longest line still fits under the smallest cap.
        var total = lines.reduce(0) { $0 + $1.count }
        var drop = 0
        while total > capBytes * 3 / 4, drop < lines.count - 1 {
            total -= lines[drop].count
            drop += 1
        }
        let kept = lines[drop...].reduce(into: Data()) { $0.append($1) }
        let temp = url.appendingPathExtension("tmp")
        // Created 0600 explicitly: the umask must not decide the log's mode after the rename.
        let fd = open(temp.path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        guard fd >= 0 else { return }
        let written = writeAll(fd, kept)
        close(fd)
        if !written || rename(temp.path, url.path) != 0 {
            unlink(temp.path)
        }
    }

    private func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else {
                return true
            }
            var offset = 0
            while offset < raw.count {
                let count = write(fd, base + offset, raw.count - offset)
                if count < 0 {
                    if errno == EINTR {
                        continue
                    }
                    return false
                }
                offset += count
            }
            return true
        }
    }

    /// `millis<TAB>process<TAB>message\n`; newlines and tabs in the message are escaped.
    private static func encode(_ redacted: String, process: Process, date: Date) -> Data {
        var flat = ""
        for scalar in redacted.unicodeScalars {
            switch scalar {
            case "\n": flat += "\\n"
            case "\r": flat += "\\r"
            case "\t": flat += "\\t"
            case "\\": flat += "\\\\"
            default: flat.unicodeScalars.append(scalar)
            }
        }
        // The message is already redacted, so a cut here only drops redacted text. Cut on a scalar boundary.
        var bytes = 0
        var cut = flat.unicodeScalars.startIndex
        for index in flat.unicodeScalars.indices {
            let size = flat.unicodeScalars[index].utf8.count
            if bytes + size > maxLineBytes {
                break
            }
            bytes += size
            cut = flat.unicodeScalars.index(after: index)
        }
        let millis = Int64((date.timeIntervalSince1970 * 1000).rounded())
        return Data("\(millis)\t\(process.rawValue)\t\(String(flat.unicodeScalars[..<cut]))\n".utf8)
    }

    private static func parse(_ data: Data) -> (entries: [Entry], skipped: Int) {
        var skipped = 0
        var lines = String(decoding: data, as: UTF8.self).split(separator: "\n", omittingEmptySubsequences: false)
        // A record ends in a newline; text after the last one is a write that did not finish.
        if let tail = lines.popLast(), !tail.isEmpty {
            skipped += 1
        }
        let entries: [Entry] = lines.filter { !$0.isEmpty }
            .compactMap { line in
                let fields = line.split(separator: "\t", maxSplits: 2, omittingEmptySubsequences: false)
                // Tabs inside a message are written escaped.
                guard fields.count == 3, !fields[2].contains("\t"), let millis = Int64(fields[0]),
                      let process = Process(rawValue: String(fields[1]))
                else {
                    skipped += 1; return nil
                }
                var message = ""
                var escaped = false
                for character in fields[2] {
                    if escaped {
                        switch character {
                        case "n": message += "\n"
                        case "r": message += "\r"
                        case "t": message += "\t"
                        default: message.append(character)
                        }
                        escaped = false
                    } else if character == "\\" {
                        escaped = true
                    } else {
                        message.append(character)
                    }
                }
                return Entry(date: Date(timeIntervalSince1970: Double(millis) / 1000), process: process, message: message)
            }
        return (entries, skipped)
    }
}
