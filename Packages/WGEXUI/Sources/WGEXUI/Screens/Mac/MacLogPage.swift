// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import SwiftUI
    import UniformTypeIdentifiers
    import WGEXCore

    /// Log (SPEC 8.4, E6): fills its page. Events lists every held event, oldest first; Raw shows the background service
    /// log, read only while Raw is shown in a window that can be seen. The tab switch, Save Log… and Export Diagnostics…
    /// sit on the title line.
    package struct MacLogPage: View {
        private let model: MacShellModel
        @Environment(\.wgexSurfaceVisible) private var surfaceVisible
        @State private var showsRaw = false
        @State private var log: MacActivityLog
        @State private var eventsFollow = HistoryFollow()
        @State private var rawFollow = HistoryFollow()
        /// The last Save Log failed; the page says so under the log until the next attempt. Its own message, not the shared toast.
        @State private var saveFailed = false

        /// Time between log reads while Raw is shown.
        package static let logRefreshInterval: Duration = .seconds(1)

        package init(model: MacShellModel) {
            self.model = model
            _log = State(initialValue: MacActivityLog(read: model.operations.readLog))
        }

        private var lines: [MacAppPagesPresentation.EventLine] {
            MacAppPagesPresentation.eventLines(model.status.recentEvents)
        }

        private var shownIsEmpty: Bool {
            // One line per event, so emptiness needs no formatting.
            showsRaw ? log.buffer.entries.isEmpty : model.status.recentEvents.isEmpty
        }

        package var body: some View {
            VStack(alignment: .leading, spacing: MacDesign.Space.groupGap) {
                MacPageTitle(MacSettingsTab.diagnostics.title)
                Group {
                    if showsRaw {
                        rawBody
                    } else {
                        eventsBody
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                .macCard(padding: 0)
                if saveFailed {
                    Text(MacStrings.theLogCouldNotBeSaved).foregroundStyle(MacDesign.error).padding(.horizontal, 4)
                        .wgexAX(.events, "saveLogError", label: MacStrings.theLogCouldNotBeSaved)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(MacStrings.logFooter)
                    Text(HistoryCopy.note(raw: showsRaw))
                }
                .font(MacDesign.caption).foregroundStyle(MacDesign.textSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 4)
            }
            .padding(MacDesign.Space.page)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .background(MacDesign.pageBackground)
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    Picker(MacStrings.eventsFormat, selection: $showsRaw) {
                        Text(MacStrings.logEvents).lineLimit(1).tag(false)
                        Text(MacStrings.logRaw).lineLimit(1).tag(true)
                    }
                    .pickerStyle(.segmented).labelsHidden().fixedSize()
                    .wgexControl(.events, "logView", label: MacStrings.eventsFormat)
                    Button(MacStrings.saveLog, action: saveLog)
                        .wgexControl(.events, "saveLog", label: MacStrings.saveLog)
                        .disabled(shownIsEmpty)
                        .lineLimit(1).fixedSize()
                    MacDiagnosticsExportButton(model: model)
                        .lineLimit(1).fixedSize()
                }
            }
            // Reads only while Raw can be seen: leaving the page or the tab, hiding the app or covering the window cancels the
            // loop. The held lines and cursor stay, so the next loop reads on from them at once.
            .task(id: showsRaw && surfaceVisible) {
                guard showsRaw, surfaceVisible else { return }
                while !Task.isCancelled {
                    await log.refresh()
                    try? await Task.sleep(for: Self.logRefreshInterval)
                }
            }
        }

        @ViewBuilder private var eventsBody: some View {
            let shown = lines
            if shown.isEmpty {
                emptyLine(MacStrings.noEventsSinceWGEXStarted)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            ForEach(shown) { line in eventRow(line).id(line.id) }
                        }
                        .padding(.vertical, 6)
                    }
                    .historyFollowing($eventsFollow, proxy: proxy, endID: shown.last?.id ?? 0, token: shown.last?.id ?? 0)
                }
            }
        }

        private func eventRow(_ line: MacAppPagesPresentation.EventLine) -> some View {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text(line.date, format: .dateTime.hour().minute().second())
                    .monospacedDigit().foregroundStyle(MacDesign.textSecondary)
                    .lineLimit(1).fixedSize()
                // The category keeps its words whole and at least the old column width; the sentence wraps.
                Text(line.category).fontWeight(.medium).foregroundStyle(MacDesign.accent)
                    .lineLimit(1).frame(minWidth: 84, alignment: .leading).fixedSize(horizontal: true, vertical: false)
                Text(line.sentence).foregroundStyle(MacDesign.text)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .font(MacDesign.body)
            .padding(.horizontal, MacDesign.Space.rowHorizontal).padding(.vertical, 3)
            .textSelection(.enabled)
            .accessibilityElement(children: .combine)
            .wgexAX(.events, "event", label: line.sentence, item: String(line.date.timeIntervalSince1970))
        }

        @ViewBuilder private var rawBody: some View {
            switch log.freshness {
            case .unavailable:
                emptyLine(MacStrings.rawLogsAreNotAvailableFromThis)
            case .empty:
                emptyLine(MacStrings.noLogLinesYet)
            case let .retained(updated):
                VStack(alignment: .leading, spacing: 0) {
                    retainedBanner(updated)
                    Divider()
                    rawLines
                }
            case .current:
                rawLines
            }
        }

        private func retainedBanner(_ updated: Date?) -> some View {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text(HistoryCopy.refreshFailedTitle).fontWeight(.medium)
                    Text(HistoryCopy.retained(updated: updated)).foregroundStyle(MacDesign.textSecondary)
                }
            } icon: {
                Image(systemName: "exclamationmark.triangle")
            }
            .font(MacDesign.body)
            .padding(.horizontal, MacDesign.Space.rowHorizontal).padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .combine)
        }

        private var rawLines: some View {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(log.buffer.entries) { entry in
                            Text(MacLogBuffer.render(entry.line))
                                .font(.system(.caption, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .id(entry.id)
                        }
                    }
                    .textSelection(.enabled)
                    .padding(.horizontal, MacDesign.Space.rowHorizontal).padding(.vertical, 6)
                }
                .historyFollowing(
                    $rawFollow, proxy: proxy, endID: log.buffer.entries.last?.id ?? 0, token: log.buffer.entries.last?.id ?? 0,
                )
            }
            .wgexAX(.events, "log", label: MacStrings.rawLog)
        }

        private func emptyLine(_ text: String) -> some View {
            Text(text).foregroundStyle(MacDesign.textSecondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                .padding(MacDesign.Space.rowHorizontal)
        }

        /// Asks for a .txt destination and writes what the shown tab shows only there.
        private func saveLog() {
            saveFailed = false
            let text = showsRaw ? log.buffer.text : MacAppPagesPresentation.eventsText(lines)
            let panel = NSSavePanel()
            panel.nameFieldStringValue = MacLogFile.suggestedName(at: Date())
            panel.allowedContentTypes = [.plainText]
            panel.canCreateDirectories = true
            panel.message = HistoryCopy.saveNote(raw: showsRaw)
            guard panel.runModal() == .OK, let url = panel.url else { return }
            do { try MacAppPagesPresentation.saveLog(text, to: url) }
            catch { saveFailed = true }
        }
    }
#endif
