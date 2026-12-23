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
    @ObservationIgnored private var renderedText = ""
    @ObservationIgnored private var renderedCount = -1
    @ObservationIgnored private var renderedLast: SharedLogFile.Entry?
    @ObservationIgnored internal let file: SharedLogFile
    @ObservationIgnored internal var refreshInterval: Duration = .seconds(1)

    internal init(file: SharedLogFile) {
        self.file = file
    }

    /// Stores a fresh read. Returns false, and publishes nothing, when it equals what is held.
    @discardableResult
    internal func update(_ fresh: [SharedLogFile.Entry]) -> Bool {
        guard fresh != entries else { return false }
        entries = fresh
        return true
    }

    /// The Raw text, formatted at most once per change.
    internal var text: String {
        if renderedCount != entries.count || renderedLast != entries.last {
            let stamp = Date.ISO8601FormatStyle(includingFractionalSeconds: true, timeZone: .gmt)
            renderedText = entries.map {
                "\($0.date.formatted(stamp)) [\($0.process.rawValue)] \($0.message)"
            }.joined(separator: "\n")
            renderedCount = entries.count
            renderedLast = entries.last
        }
        return renderedText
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
            // Reading is cheap; formatting happens only if the Raw view asks for `logText`, and nothing is published when
            // the file has not changed, so an idle log does not wake the screen.
            log.update(log.file.read())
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
