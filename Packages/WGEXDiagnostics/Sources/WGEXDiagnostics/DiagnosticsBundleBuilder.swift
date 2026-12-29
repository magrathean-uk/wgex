// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation

/// Errors contain no caller text, paths, platform errors or secrets.
public enum DiagnosticsError: Error, Sendable, LocalizedError {
    case sizeLimit, sectionUnavailable, encodingFailed, cancelled

    /// Fixed English sentences, so a failed export is readable without any platform or caller text.
    public var errorDescription: String? {
        switch self {
        case .sizeLimit: "The diagnostics are larger than the export limit."
        case .sectionUnavailable: "Part of the system information could not be collected."
        case .encodingFailed: "The diagnostics could not be encoded."
        case .cancelled: "The diagnostics export was cancelled."
        }
    }
}

/// Facts the caller knows about the collection, recorded in the manifest. None of them contain private text.
public struct DiagnosticsBundleContext: Sendable {
    /// When the collecting process started; after a restart earlier log lines no longer exist.
    public var collectorStartedAt: Date?
    /// Log lines the producer already left out (for example because of a reply bound).
    public var omittedLogLines: Int
    /// The log was left out as a whole because a stored tunnel or key could not be read, so it could not be redacted safely.
    public var logsWithheld: Bool
    public init(collectorStartedAt: Date? = nil, omittedLogLines: Int = 0, logsWithheld: Bool = false) {
        self.collectorStartedAt = collectorStartedAt; self.omittedLogLines = max(0, omittedLogLines)
        self.logsWithheld = logsWithheld
    }

    fileprivate var withheldNotes: [String] {
        logsWithheld ? ["logs: unavailable (\(DiagnosticsSection.UnavailableReason.keysUnreadable.rawValue))"] : []
    }
}

/// Integration seam for system information, key-free profile summaries, routes, DNS and pf.
/// Implementations must bound collection; the builder redacts every returned section.
public protocol DiagnosticsSectionSource: Sendable {
    func diagnosticsSections() throws -> [DiagnosticsSection]
}

/// Section names are deliberately constrained; user names never become ZIP paths.
public struct DiagnosticsSection: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public enum Kind: String, Sendable, CaseIterable {
        case systemInfo, profileSummaries, pf, routes, dns, provider
    }

    public var description: String {
        "<DiagnosticsSection>"
    }

    public var debugDescription: String {
        description
    }

    /// Why a section holds only a note. Fixed words: never tool output, paths, addresses or platform error text.
    public enum UnavailableReason: String, Sendable, CaseIterable {
        /// The section could not be read.
        case unreadable
        /// The section was over its size limit.
        case tooLarge = "too-large"
        /// The tool that produces the section exited with a failure.
        case toolFailed = "tool-failed"
        /// A stored tunnel or key could not be read, so private values could not be removed from the section.
        case keysUnreadable = "stored-tunnel-or-key-unreadable"
    }

    public let kind: Kind
    public let unavailableReason: UnavailableReason?
    private let text: String
    public init(kind: Kind, text: String) {
        self.kind = kind; self.text = text; unavailableReason = nil
    }

    /// A section that could not be collected: it holds a short fixed note, and the manifest names it.
    public static func unavailable(_ kind: Kind, reason: UnavailableReason) -> DiagnosticsSection {
        DiagnosticsSection(kind: kind, reason: reason)
    }

    private init(kind: Kind, reason: UnavailableReason) {
        self.kind = kind; unavailableReason = reason
        text = reason == .keysUnreadable
            ? "This section was left out (\(reason.rawValue)): without every stored tunnel and key it cannot be redacted safely."
            : "This section was unavailable (\(reason.rawValue)); manifest.json lists what is missing from the archive."
    }

    fileprivate func redacted(using redactor: Redactor) -> Data {
        Data(redactor.redact(text).utf8)
    }
}

/// Vocabulary mirrors the daemon wire shape without a backend dependency.
public struct DiagnosticsArchive: Sendable {
    public let createdAt: Date
    public let archive: Data
    public let filename: String
}

/// Foundation-only collection seams and a native stored-ZIP writer; usable in extensions.
/// The daemon must apply per-uid filtering before supplying rings and sections.
public struct DiagnosticsBundleBuilder: Sendable {
    public static let maximumBytes = 10 * 1024 * 1024
    private let redactor: Redactor
    private let limit: Int
    private static let manifestReserve = 16 * 1024
    public init(redactor: Redactor, maximumBytes: Int = DiagnosticsBundleBuilder.maximumBytes) {
        self.redactor = redactor; limit = min(maximumBytes, Self.maximumBytes)
    }

    public func build(
        rings: [LogRing], sources: [any DiagnosticsSectionSource] = [], createdAt: Date = Date(),
        context: DiagnosticsBundleContext = DiagnosticsBundleContext(),
    ) throws(DiagnosticsError) -> DiagnosticsArchive {
        var entries: [StoredZIP.Entry] = []
        var total = 0
        func add(_ name: String, data: Data) throws(DiagnosticsError) {
            guard data.count <= limit - total else { throw .sizeLimit }
            total += data.count; entries.append(StoredZIP.Entry(name: name, data: data))
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        var omitted = context.omittedLogLines
        // Logs may use at most half the bundle, so a large log can never push the system sections out.
        let logBudget = limit / 2
        var logBytes = 0
        for (index, ring) in rings.enumerated() {
            try cancellationPoint()
            let (data, dropped) = try encodedLog(ring, budget: logBudget - logBytes, encoder: encoder)
            omitted += dropped
            logBytes += data.count
            try add("logs/process-\(index).json", data: data)
        }
        var missing = context.withheldNotes
        for (index, source) in sources.enumerated() {
            try cancellationPoint()
            let collected = try collect(source, index: index, used: total)
            missing += collected.missing
            for (name, data) in collected.files {
                try add(name, data: data)
            }
        }
        let hashes = entries.sorted(by: { $0.name < $1.name }).map {
            ManifestEntry(name: $0.name, sha256: SHA256.hash(data: $0.data).map { String(format: "%02x", $0) }.joined())
        }
        try cancellationPoint()
        var notes = missing
        if omitted > 0 {
            notes.append("logs: \(omitted) oldest log lines were left out to stay within the size limit")
        }
        let manifest = Manifest(
            version: 1, partial: !notes.isEmpty, notes: notes, omittedLogLines: omitted,
            collectorStartedAt: context.collectorStartedAt.map(Self.timestamp), entries: hashes,
        )
        do { try add("manifest.json", data: encoder.encode(manifest)) }
        catch let error as DiagnosticsError { throw error }
        catch { throw .encodingFailed }
        let archive = try StoredZIP.archive(entries, maximumBytes: limit)
        // ZIP metadata is fixed at 1980-01-01; only the download filename uses the supplied date.
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withFullDate]; formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return DiagnosticsArchive(
            createdAt: createdAt,
            archive: archive,
            filename: "wgex-diagnostics-\(formatter.string(from: createdAt)).zip",
        )
    }

    /// A source's files and the manifest notes for what it could not provide. A source that cannot be read costs its
    /// sections, not the archive; cancellation is still a cancellation. Room for the manifest stays free, so one oversized
    /// section is labelled instead of costing the archive.
    private func collect(
        _ source: any DiagnosticsSectionSource, index: Int, used: Int,
    ) throws(DiagnosticsError) -> (files: [(String, Data)], missing: [String]) {
        var sections: [DiagnosticsSection]
        do { sections = try source.diagnosticsSections() } catch {
            try cancellationPoint()
            if error is CancellationError { throw .cancelled }
            let note = DiagnosticsSection.unavailable(.systemInfo, reason: .unreadable)
            return (
                [("sections/\(index)-unavailable.txt", note.redacted(using: redactor))],
                ["sections: unavailable (\(DiagnosticsSection.UnavailableReason.unreadable.rawValue))"],
            )
        }
        var files: [(String, Data)] = [], missing: [String] = [], total = used
        for sectionIndex in sections.indices {
            var data = sections[sectionIndex].redacted(using: redactor)
            if data.count > limit - total - Self.manifestReserve, sections[sectionIndex].unavailableReason == nil {
                sections[sectionIndex] = .unavailable(sections[sectionIndex].kind, reason: .tooLarge)
                data = sections[sectionIndex].redacted(using: redactor)
            }
            let kind = sections[sectionIndex].kind.rawValue
            if let reason = sections[sectionIndex].unavailableReason {
                missing.append("\(kind): unavailable (\(reason.rawValue))")
            }
            total += data.count
            files.append(("sections/\(index)-\(kind)-\(sectionIndex).txt", data))
        }
        return (files, missing)
    }

    /// Encodes the ring; oldest lines go first when it exceeds the budget, since the newest are what a support reader needs.
    private func encodedLog(_ ring: LogRing, budget: Int, encoder: JSONEncoder) throws(DiagnosticsError) -> (Data, dropped: Int) {
        var lines = ring.redactedLines(using: redactor).map(LogLineRecord.init)
        var dropped = 0
        do {
            var data = try encoder.encode(lines)
            while data.count > budget, !lines.isEmpty {
                let drop = max(1, lines.count / 10)
                lines.removeFirst(drop); dropped += drop
                data = try encoder.encode(lines)
            }
            return (data, dropped)
        } catch { throw .encodingFailed }
    }

    private func cancellationPoint() throws(DiagnosticsError) {
        if Task.isCancelled { throw .cancelled }
    }

    fileprivate static func timestamp(_ date: Date) -> String {
        date.formatted(Date.ISO8601FormatStyle(includingFractionalSeconds: true, timeZone: .gmt))
    }
}

/// One log line as written to the archive: a readable UTC `time` beside the millisecond `date`.
private struct LogLineRecord: Encodable {
    let time: String
    let date: Int64
    let category: String
    let message: String
    init(_ line: LogRing.RedactedLine) {
        // Both fields come from the same whole millisecond. The formatter truncates to milliseconds, and a binary double
        // can sit just below the intended millisecond, so the formatted date is the middle of that millisecond.
        let milliseconds = Int64((line.date.timeIntervalSince1970 * 1000).rounded())
        date = milliseconds
        time = DiagnosticsBundleBuilder.timestamp(Date(timeIntervalSince1970: (Double(milliseconds) + 0.5) / 1000))
        category = line.category; message = line.message
    }
}

/// `partial` is true whenever something the reader might expect was left out; `notes` say what, in fixed words.
private struct Manifest: Encodable {
    let version: Int
    let partial: Bool
    let notes: [String]
    let omittedLogLines: Int
    let collectorStartedAt: String?
    let entries: [ManifestEntry]
}

private struct ManifestEntry: Encodable {
    let name: String
    let sha256: String
}
