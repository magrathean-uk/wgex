// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(iOS)
    import SwiftUI
    import UIKit
    import UniformTypeIdentifiers
    import WGEXCore

    /// Export of one tunnel from its page, with the same plain statement about private keys that the export of every tunnel
    /// makes: Share without keys, Save as a .conf file with keys, and Show as a QR code with keys. The keys are read only
    /// after the confirmation. A QR code stays up only while the app is in the foreground and keeps the screen awake while
    /// it shows; the brightness is left to the system.
    internal struct IOSTunnelExportSection<Model: IOSAppState>: View {
        private let profile: TunnelProfile
        @State private var flow: TunnelExportFlow
        @State private var document: ConfigurationFile?
        @State private var filename = ExportModel.defaultFilename
        @State private var showsFileExporter = false
        @State private var code: QRCodeView?
        @State private var outcome: ExportOutcome?
        @Environment(\.scenePhase) private var scenePhase

        internal init(model: Model, profile: TunnelProfile) {
            self.profile = profile
            let id = profile.id
            _flow = State(initialValue: TunnelExportFlow(load: {
                guard let current = model.profiles.first(where: { $0.id == id }) else { throw ExportError.fileWriteFailed }
                return try await model.exportModel(for: current)
            }))
        }

        private var confirmingPurpose: ExportModel.Purpose? {
            if case let .confirming(purpose) = flow.phase { purpose } else { nil }
        }

        internal var body: some View {
            Section {
                ShareLink(ExportCopy.shareTitle, item: serialiseWgQuick(profile))
                    .accessibilityIdentifier("wgex.tunnel.exportShare")
                Button(ExportCopy.fileTitle) { flow.request(.file) }
                    .disabled(flow.phase == .preparing)
                    .accessibilityIdentifier("wgex.tunnel.exportFile")
                Button(ExportCopy.qrTitle) { flow.request(.qr) }
                    .disabled(flow.phase == .preparing)
                    .accessibilityIdentifier("wgex.tunnel.exportQR")
                if flow.phase == .preparing {
                    HStack { ProgressView(); Text(ExportCopy.tunnelPreparing) }
                }
                if flow.phase == .failed {
                    Text(ExportCopy.failedGeneric).foregroundStyle(IOSDesign.error)
                        .accessibilityIdentifier("wgex.tunnel.exportFailed")
                } else if let outcome {
                    Label(outcome.message, systemImage: outcome.isFailure ? "exclamationmark.triangle" : "checkmark.circle")
                        .accessibilityIdentifier("wgex.export.outcome")
                }
            } header: {
                Text(ExportCopy.sectionTitle)
            } footer: {
                Text(ExportCopy.shareNote)
                ForEach(ExportModel.notices(for: [profile]), id: \.self) { Text($0) }
            }
            .confirmationDialog(
                confirmingPurpose == .qr ? ExportCopy.qrConfirmTitle : ExportCopy.fileConfirmTitle,
                isPresented: Binding(get: { confirmingPurpose != nil }, set: { if !$0 { flow.cancelConfirmation() } }),
                titleVisibility: .visible,
            ) {
                Button(confirmingPurpose == .qr ? ExportCopy.qrConfirmButton : ExportCopy.fileConfirmButton) { flow.confirm() }
                Button(UserStrings.cancel, role: .cancel) { flow.cancelConfirmation() }
            } message: {
                Text(confirmingPurpose == .qr ? ExportCopy.qrConfirmMessage : ExportCopy.fileConfirmMessage)
            }
            .onChange(of: flow.phase) { _, phase in
                if case .granted = phase { present() }
            }
            .onChange(of: scenePhase) { _, phase in
                if phase != .active { clear() }
            }
            .onDisappear { clear() }
            .fileExporter(
                isPresented: $showsFileExporter, document: document, contentType: .data, defaultFilename: filename,
            ) { result in
                document = nil
                switch result {
                case let .success(url): outcome = .fileSaved(name: url.lastPathComponent)
                case let .failure(error):
                    outcome = (error as? CocoaError)?.code == .userCancelled ? .cancelled : .failed(.generic)
                }
            }
            .onChange(of: showsFileExporter) { _, showing in
                if !showing { document = nil }
            }
            .sheet(isPresented: Binding(get: { code != nil }, set: { if !$0 { clear() } })) {
                if let code { IOSQRCodeSheet(code: code) { clear() } }
            }
        }

        /// Turns the confirmed grant into the file exporter or the QR sheet; the grant is used once.
        private func present() {
            guard let grant = flow.takeGrant() else { return }
            outcome = nil
            do {
                switch flow.lastPurpose {
                case .qr:
                    let shown = try QRCodeView(payload: grant.confirmedQRPayload())
                    if let failure = shown.failure { outcome = .failed(failure) } else { code = shown }
                case .file:
                    document = try ConfigurationFile(grant.confirmedFileText())
                    filename = grant.suggestedFilename
                    showsFileExporter = true
                }
            } catch { outcome = .failed(.generic) }
        }

        private func clear() {
            code = nil; document = nil; outcome = nil
            flow.close()
        }
    }

    /// The QR code on its own sheet: a warning, the code in a square of its own, and Done. The screen stays awake while
    /// the sheet is up and the previous setting returns when it goes.
    private struct IOSQRCodeSheet: View {
        let code: QRCodeView
        let done: () -> Void
        @State private var hold = ScreenAwakeHold(
            read: { UIApplication.shared.isIdleTimerDisabled },
            write: { UIApplication.shared.isIdleTimerDisabled = $0 },
        )

        var body: some View {
            NavigationStack {
                ScrollView {
                    VStack(spacing: IOSDesign.Space.medium) {
                        Text(EditorStrings.qrWarning).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                        code.frame(maxWidth: 360).frame(maxWidth: .infinity)
                    }
                    .padding()
                }
                .navigationTitle(EditorStrings.qr)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button(EditorStrings.done, action: done).accessibilityIdentifier("wgex.export.done")
                    }
                }
            }
            .onAppear { hold.acquire() }
            .onDisappear { hold.release() }
        }
    }
#endif
