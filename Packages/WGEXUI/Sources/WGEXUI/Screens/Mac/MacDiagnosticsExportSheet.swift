// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import SwiftUI
    import UniformTypeIdentifiers

    /// Lists what the bundle holds, offers the log toggle, then exports. The save panel opens only after the daemon replied.
    package struct MacDiagnosticsExportSheet: View {
        @Environment(\.dismiss) private var dismiss
        @State private var export: MacDiagnosticsExport

        package init(model: MacShellModel) {
            _export = State(initialValue: MacDiagnosticsExport(
                operations: model.operations,
                chooseDestination: Self.askForDestination,
            ))
        }

        package var body: some View {
            VStack(alignment: .leading, spacing: 12) {
                Text(MacStrings.exportDiagnostics).font(.title3.weight(.semibold))
                Text(MacStrings.theArchiveHoldsTheseRedactedItems)
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(MacStrings.diagnosticsContents, id: \.self) { Label($0, systemImage: "checkmark.circle") }
                }
                Toggle(MacStrings.includeLogs, isOn: $export.includeLogs)
                    .wgexControl(.settings, "includeDiagnosticsLogs", label: MacStrings.includeLogs)
                    .disabled(export.isWorking)
                if case let .failed(message) = export.phase {
                    Text(message).foregroundStyle(MacDesign.error).accessibilityIdentifier("wgex.settings.diagnosticsError")
                }
                if export.phase == .saved {
                    Text(export.savedMessage).wgexAX(.settings, "diagnosticsResult", label: export.savedMessage)
                    Text(MacStrings.diagnosticsAttachNote).font(MacDesign.caption).foregroundStyle(MacDesign.label2)
                        .fixedSize(horizontal: false, vertical: true)
                        .wgexAX(.settings, "diagnosticsAttachNote", label: MacStrings.diagnosticsAttachNote)
                    Button(MacStrings.revealInFinder) { export.revealInFinder() }
                        .wgexControl(.settings, "revealDiagnostics", label: MacStrings.revealInFinder)
                }
                HStack {
                    Spacer()
                    Button(export.phase == .saved ? MacStrings.done : MacStrings.cancel) {
                        export.abandon()
                        dismiss()
                    }
                        .wgexControl(.settings, "closeDiagnosticsSheet", label: MacStrings.cancel)
                        .keyboardShortcut(.cancelAction)
                        .disabled(export.isWriting)
                    Button(MacStrings.exportEllipsis) { export.start() }
                        .wgexControl(.settings, "exportDiagnostics", label: MacStrings.exportDiagnostics)
                        .buttonStyle(.macPrimary)
                        .keyboardShortcut(.defaultAction)
                        .disabled(export.isWorking || export.phase == .saved)
                }
            }
            .buttonStyle(.macSecondary)
            .padding(20).frame(width: 440)
            .background(MacDesign.pageBackground)
            .interactiveDismissDisabled(export.isWriting)
            .onDisappear { export.abandon() }
        }

        /// Non-modal: `begin` returns at once and the run loop keeps serving the main window while the panel is open.
        /// Cancelling the export closes the panel, which answers it once as cancelled.
        @MainActor private static func askForDestination(_ name: String) async -> URL? {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = name
            panel.allowedContentTypes = [.zip]
            panel.canCreateDirectories = true
            return await withTaskCancellationHandler {
                await withCheckedContinuation { continuation in
                    guard !Task.isCancelled else { continuation.resume(returning: nil); return }
                    panel.begin { continuation.resume(returning: $0 == .OK ? panel.url : nil) }
                }
            } onCancel: {
                Task { @MainActor in panel.cancel(nil) }
            }
        }
    }

    /// The "Export Diagnostics…" button with its sheet; the sheet never blocks the main window.
    package struct MacDiagnosticsExportButton: View {
        @Bindable private var model: MacShellModel

        package init(model: MacShellModel) {
            self.model = model
        }

        package var body: some View {
            Button(MacStrings.exportDiagnosticsEllipsis) { model.presentsDiagnosticsExport = true }
                .wgexControl(.settings, "exportDiagnosticsOpen", label: MacStrings.exportDiagnostics)
                .sheet(isPresented: $model.presentsDiagnosticsExport) { MacDiagnosticsExportSheet(model: model) }
        }
    }
#endif
