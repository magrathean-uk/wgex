// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Observation
import WGEXCore
import WGEXDiagnostics
import WGEXNEClient

/// A backend whose tunnel keeps a report of its own that is read only on request.
internal nonisolated protocol ProviderReportSource: Sendable {
    func refreshProviderReport() async
}

extension NEManagerClient: ProviderReportSource {}

@MainActor @Observable
internal final class IOSLogState {
    /// The persisted lines as last read. Text is built from them only when something asks for it (the Raw view).
    internal private(set) var entries: [SharedLogFile.Entry] = []
    /// The Raw text of `entries`, or nil while nothing has asked for it since they last changed.
    @ObservationIgnored internal private(set) var renderedText: String?
    @ObservationIgnored internal let file: SharedLogFile
    /// The version of the file that `entries` came from.
    @ObservationIgnored internal var version: SharedLogFile.Version?
    @ObservationIgnored internal var refreshInterval: Duration = .seconds(1)

    internal init(file: SharedLogFile) {
        self.file = file
    }

    /// Stores a fresh read. Returns false, and publishes nothing, when it equals what is held.
    @discardableResult
    internal func update(_ fresh: [SharedLogFile.Entry]) -> Bool {
        guard fresh != entries else { return false }
        entries = fresh
        // Any entry can change, not only the last: a late write is sorted in before it, and eviction removes older ones. This
        // comes after the new entries, so that an observer that reads the text as they change cannot store the old one again.
        renderedText = nil
        return true
    }

    /// The Raw text, formatted at most once per change.
    internal var text: String {
        // Read even when the text is at hand, so that a view that shows it hears of the next change.
        let entries = entries
        if let renderedText {
            return renderedText
        }
        let stamp = Date.ISO8601FormatStyle(includingFractionalSeconds: true, timeZone: .gmt)
        let text = entries.map {
            "\($0.date.formatted(stamp)) [\($0.process.rawValue)] \($0.message)"
        }.joined(separator: "\n")
        renderedText = text
        return text
    }
}

internal extension AppModel {
    var logText: String {
        log.text
    }

    /// The view owns this task. Closing it cancels polling; reopening reads the persisted log immediately.
    func watchLog() async {
        async let events: Void = watchEvents()
        await watchLines()
        await events
    }

    /// The running tunnel keeps its handshakes itself, so it is asked for them while the page is open; they arrive with the
    /// status as events.
    private func watchEvents() async {
        guard let source = backend as? any ProviderReportSource else { return }
        while !Task.isCancelled {
            await source.refreshProviderReport()
            do { try await Task.sleep(for: .seconds(5)) }
            catch { break }
        }
    }

    private func watchLines() async {
        while !Task.isCancelled {
            // A full log is slow to read, so an unchanged file is not read again and a changed one is read off the main thread.
            // Formatting happens only if the Raw view asks for `logText`, and nothing is published without a change, so an idle
            // log does not wake the screen.
            if let fresh = await log.file.read(changedSince: log.version) {
                log.version = fresh.version
                log.update(fresh.entries)
            }
            do { try await Task.sleep(for: log.refreshInterval) }
            catch { break }
        }
    }

    /// Reads a fresh snapshot, including lines written since the view's last refresh.
    func exportLog() -> Data {
        log.file.export()
    }

    enum LogLifecycle: String {
        case started = "App session started"
        case stopped = "App session ended"
    }

    func logLifecycle(_ event: LogLifecycle) {
        log.file.append(event.rawValue, process: .app)
    }

    /// Only fixed phase names cross this boundary, never profile names, configuration or error descriptions.
    func logPhase(_ phase: TunnelPhase) {
        let message = switch phase {
        case .idle: "Tunnel idle"
        case .preparing: "Tunnel preparing"
        case .configuring: "Tunnel configuring"
        case .active: "Tunnel active"
        case .reasserting: "Tunnel reasserting"
        case .stopping: "Tunnel stopping"
        case .captiveWindow: "Tunnel captive window"
        case .failed: "Tunnel failed"
        }
        log.file.append(message, process: .app)
    }
}
