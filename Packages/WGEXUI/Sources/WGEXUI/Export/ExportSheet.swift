// SPDX-License-Identifier: MIT
import SwiftUI
import WGEXCore
#if os(macOS)
    import AppKit
    import UniformTypeIdentifiers
#elseif os(iOS)
    import UniformTypeIdentifiers
#endif

/// What the export sheet offers, in the order it is shown: what another device can import (the file, the QR code) first, and
/// the copy without keys, which nothing can import as it stands, last.
public enum ExportOption: Equatable, Sendable, CaseIterable {
    case file, qr, shareWithoutKeys
}

/// Only placeholder text reaches ShareLink. Keys require a separate confirmation sheet.
public struct ExportSheet: View {
    @Bindable private var model: ExportModel
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dismiss) private var dismiss
    @State private var showsConfirmation = false
    @State private var qrView: QRCodeView?
    @State private var outcome: ExportOutcome?
    @State private var confirmedPurpose: ExportModel.Purpose?
    #if os(iOS)
        @State private var document: ConfigurationFile?
        @State private var showsFileExporter = false
    #endif

    public init(model: ExportModel) {
        self.model = model
    }

    public var body: some View {
        Form {
            // The sheet can be opened for a tunnel the person did not just click (from the command line), so it names it.
            Section { LabeledContent(ExportCopy.tunnelLabel, value: model.profile.name) }
            #if !os(tvOS)
                ForEach(ExportOption.allCases, id: \.self) { option in
                    section(for: option)
                }
            #else
                Section { Text(EditorStrings.qrUnavailable) }
            #endif
            if let outcome {
                Section { outcomeRow(outcome) }
            }
            if let qrView, outcome?.isFailure != true {
                Section(EditorStrings.qr) {
                    Text(EditorStrings.qrWarning)
                    // A dedicated square: the code never shares its space with other content.
                    qrView
                    #if os(macOS)
                        .frame(width: 320, height: 320)
                    #else
                        .frame(maxWidth: 360)
                    #endif
                        .frame(maxWidth: .infinity)
                }
            }
        }
        .navigationTitle(EditorStrings.export)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button(EditorStrings.done) { clear(); dismiss() }.wgexControl(.export, "done", label: EditorStrings.done)
                    .buttonStyle(.glass)
            }
        }
        .sheet(isPresented: $showsConfirmation, onDismiss: exportAfterDismissal) { confirmation }
        .onDisappear { clear() }
        .onChange(of: scenePhase) {
            _, phase in if phase != .active {
                qrView = nil; outcome = nil; confirmedPurpose = nil; model.cancel()
                // The confirmation goes with its request: left open, its button would confirm nothing.
                showsConfirmation = false
            }
        }
        #if os(iOS)
        .fileExporter(
            isPresented: $showsFileExporter,
            document: document,
            contentType: .data,
            defaultFilename: model.suggestedFilename,
        ) { result in
            document = nil
            switch result {
            case let .success(url): outcome = .fileSaved(name: url.lastPathComponent)
            case let .failure(error):
                outcome = (error as? CocoaError)?.code == .userCancelled ? .cancelled : .failed(.generic)
            }
        }
        .onChange(of: showsFileExporter) {
            _, showing in if !showing {
                document = nil
            }
        }
        #endif
    }

    #if !os(tvOS)
        @ViewBuilder
        private func section(for option: ExportOption) -> some View {
            switch option {
            case .file:
                Section {
                    Button(ExportCopy.fileTitle) { request(.file) }
                        .wgexControl(.export, "exportFile", label: ExportCopy.fileTitle)
                } footer: {
                    Text(ExportCopy.fileNote)
                    if !model.isFinished { Text(ExportCopy.unfinished) }
                    if let notice = model.originalLinesNotice { Text(notice) }
                    if let notice = model.unusedLinesNotice { Text(notice) }
                }
            case .qr where !model.isFinished:
                EmptyView()
            case .qr:
                Section {
                    Button(ExportCopy.qrTitle) { request(.qr) }
                        .wgexControl(.export, "qr", label: ExportCopy.qrTitle)
                } footer: { Text(ExportCopy.qrNote) }
            case .shareWithoutKeys:
                Section {
                    ShareLink(ExportCopy.shareTitle, item: model.shareableText)
                        .wgexControl(.export, "share", label: ExportCopy.shareTitle)
                } footer: { Text(ExportCopy.shareNote) }
            }
        }
    #endif

    private var confirmation: some View {
        NavigationStack {
            Form {
                let isQR = model.pendingPurpose == .qr
                LabeledContent(ExportCopy.tunnelLabel, value: model.profile.name)
                Text(isQR ? ExportCopy.qrConfirmMessage : ExportCopy.fileConfirmMessage)
                Button(isQR ? ExportCopy.qrConfirmButton : ExportCopy.fileConfirmButton) { confirm() }
                    .wgexControl(.export, "confirm", label: isQR ? ExportCopy.qrConfirmButton : ExportCopy.fileConfirmButton)
                    .buttonStyle(.glassProminent).prominentTint()
                Button(EditorStrings.cancel, role: .cancel) { outcome = nil; model.cancel(); showsConfirmation = false }.wgexControl(
                    .export,
                    "cancel",
                    label: EditorStrings
                        .cancel,
                )
            }
            .navigationTitle(model.pendingPurpose == .qr ? ExportCopy.qrConfirmTitle : ExportCopy.fileConfirmTitle)
        }
    }

    private func request(_ purpose: ExportModel.Purpose) {
        model.request(purpose); showsConfirmation = true
    }

    private func confirm() {
        confirmedPurpose = model.pendingPurpose
        model.confirm(); showsConfirmation = false
    }

    private func outcomeRow(_ outcome: ExportOutcome) -> some View {
        Label(outcome.message, systemImage: symbol(outcome))
            .foregroundStyle(outcome.isFailure ? Self.failureColour : Color.primary)
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("wgex.export.outcome")
    }

    /// The error token of the platform's design sheet; tvOS has no token set, so its semantic error colour.
    private static var failureColour: Color {
        #if os(iOS)
            IOSDesign.error
        #elseif os(macOS)
            MacDesign.error
        #else
            Color(.systemRed)
        #endif
    }

    private func symbol(_ outcome: ExportOutcome) -> String {
        switch outcome {
        case .qrShown, .fileSaved, .archiveSaved: "checkmark.circle"
        case .cancelled: "minus.circle"
        case .failed: "exclamationmark.triangle"
        }
    }

    private func exportAfterDismissal() {
        guard let purpose = confirmedPurpose else { model.cancel(); return }
        confirmedPurpose = nil
        do {
            if purpose == .qr {
                #if !os(tvOS)
                    let code = try QRCodeView(payload: model.confirmedQRPayload())
                    if let failure = code.failure {
                        qrView = nil; outcome = .failed(failure)
                    } else {
                        qrView = code; outcome = .qrShown
                    }
                #endif
            } else {
                #if os(macOS)
                    let panel = NSSavePanel()
                    panel.nameFieldStringValue = model.suggestedFilename
                    panel.allowedContentTypes = [UTType(filenameExtension: "conf") ?? .data]
                    guard panel.runModal() == .OK, let url = panel.url else { model.cancel(); outcome = .cancelled; return }
                    try model.writeConfirmedFile(to: url)
                    outcome = .fileSaved(name: url.lastPathComponent)
                #elseif os(iOS)
                    // The file exporter reports saved, cancelled or failed.
                    outcome = nil
                    document = try ConfigurationFile(model.confirmedFileText()); showsFileExporter = true
                #endif
            }
        } catch { outcome = .failed(.generic) }
    }

    private func clear() {
        qrView = nil; outcome = nil; confirmedPurpose = nil; model.cancel()
        #if os(iOS)
            document = nil
        #endif
    }
}
