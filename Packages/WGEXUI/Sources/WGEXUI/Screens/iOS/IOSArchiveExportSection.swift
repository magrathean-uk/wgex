// SPDX-License-Identifier: MIT

#if os(iOS)
    import SwiftUI
    import UIKit
    import WGEXCore

    private struct IOSArchiveActivitySheet: UIViewControllerRepresentable {
        let url: URL

        func makeUIViewController(context _: Context) -> UIActivityViewController {
            UIActivityViewController(activityItems: [url], applicationActivities: nil)
        }

        func updateUIViewController(_: UIActivityViewController, context _: Context) {}
    }

    /// The export of every tunnel for the General page: says plainly that the archive holds private keys and asks before
    /// preparing it, shows progress, and offers a retry if preparing failed. Drop it into the page's `Form` as a section.
    public struct IOSArchiveExportSection<Model: IOSAppState>: View {
        private let model: Model
        @State private var flow: ArchiveExportFlow

        public init(model: Model) {
            self.model = model
            _flow = State(initialValue: ArchiveExportFlow(
                prepare: { try await model.exportArchive() },
                discard: { try? FileManager.default.removeItem(at: $0.deletingLastPathComponent()) },
            ))
        }

        private var disabled: Bool {
            model.profiles.isEmpty || model.isBusy || flow.phase == .preparing
        }

        public var body: some View {
            Section {
                Button(ExportCopy.archiveTitle) { flow.request() }
                    .disabled(disabled)
                    .accessibilityIdentifier("wgex.general.exportArchive")
                    .confirmationDialog(
                        ExportCopy.archiveConfirmTitle,
                        isPresented: Binding(get: { flow.phase == .confirming }, set: { if !$0 { flow.cancelConfirmation() } }),
                        titleVisibility: .visible,
                    ) {
                        Button(ExportCopy.archiveConfirmButton) { flow.confirm() }
                        Button(UserStrings.cancel, role: .cancel) { flow.cancelConfirmation() }
                    } message: {
                        Text(ExportCopy.archiveConfirmMessage)
                    }
                    .sheet(
                        isPresented: Binding(
                            get: { if case .ready = flow.phase { true } else { false } },
                            set: { if !$0 { flow.close() } },
                        ),
                    ) {
                        if case let .ready(url) = flow.phase { IOSArchiveActivitySheet(url: url).onAppear { flow.sheetAppeared() } }
                    }
                    .onDisappear { flow.leavePage() }
                switch flow.phase {
                case .preparing:
                    HStack { ProgressView(); Text(ExportCopy.archivePreparing) }
                case .ready:
                    Label(ExportCopy.archiveReadyNote, systemImage: "checkmark.circle")
                case .failed:
                    Text(ExportCopy.archiveFailed).foregroundStyle(IOSDesign.error)
                    Button(ExportCopy.archiveRetry) { flow.request() }
                        .disabled(disabled)
                        .accessibilityIdentifier("wgex.general.exportArchiveRetry")
                case .idle, .confirming:
                    EmptyView()
                }
            } footer: {
                Text(ExportCopy.archiveNote)
                ForEach(ExportModel.notices(for: model.profiles), id: \.self) { Text($0) }
            }
        }
    }
#endif
