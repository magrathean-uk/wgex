// SPDX-License-Identifier: MIT
import SwiftUI
import WGEXCore

/// The review's title and button words; the defaults are the shared words, and iPhone and iPad pass the Mac's.
public struct ImportReviewLabels: Sendable {
    public var title: String
    public var add: String
    public var addAndActivate: String

    public init(title: String, add: String, addAndActivate: String) {
        self.title = title; self.add = add; self.addAndActivate = addAndActivate
    }

    public static let standard = ImportReviewLabels(
        title: EditorStrings.review, add: EditorStrings.importProfile, addAndActivate: EditorStrings.importConnect,
    )
}

public struct ImportReviewScreen: View {
    @Bindable private var model: ImportReviewModel
    private let labels: ImportReviewLabels
    /// The owner's latest operation message (for example why a save failed). Shown with the review, so it is never lost.
    private let operationMessage: String?
    private let onImport: (TunnelProfile, borrowing ParsedSecrets) throws -> Void
    private let onImportAndConnect: (TunnelProfile, borrowing ParsedSecrets) throws -> Void
    /// False where nothing may connect yet (guided migration): only Add is offered.
    private let offersActivation: Bool

    public init(
        model: ImportReviewModel,
        onImport: @escaping (TunnelProfile, borrowing ParsedSecrets) throws -> Void,
        onImportAndConnect: @escaping (TunnelProfile, borrowing ParsedSecrets) throws -> Void,
        labels: ImportReviewLabels = .standard,
        operationMessage: String? = nil,
        offersActivation: Bool = true,
    ) {
        self.offersActivation = offersActivation
        self.operationMessage = operationMessage
        self.model = model; self.onImport = onImport; self.onImportAndConnect = onImportAndConnect; self.labels = labels
    }

    public var body: some View {
        Form {
            Section(EditorStrings.interface) { TextField(EditorStrings.name, text: $model.name).wgexControl(
                .importReview,
                "name",
                label: EditorStrings.name,
            ) }
            summarySection
            if model.showsIPv6PolicyChoice {
                Section(EditorStrings.ipv6) { ImportIPv6PolicyPicker(model: model) }
            }
            if !model.errors.isEmpty {
                Section(EditorStrings.errors) { EditorDiagnosticsView(model.errors); Text(EditorStrings.importBlocked) }
            }
            if !model.warnings.isEmpty {
                Section(EditorStrings.warnings) {
                    EditorDiagnosticsView(model.warnings)
                    ForEach(Self.hookLines(for: model.warnings), id: \.self) { Text($0) }
                }
            }
            if !model.hooks.isEmpty || model.convertsHooks {
                Section { hookReview }
            }
            if !model.duplicates.isEmpty {
                Section(EditorStrings.duplicates) {
                    if model.duplicates.contains(where: \.sameName) {
                        Text(EditorStrings.duplicateName)
                    }
                    if model.keyInUseElsewhere {
                        Text(EditorStrings.duplicateKey)
                    }
                }
            }
            Section {
                Button(labels.add) { model.confirm(using: onImport) }.wgexControl(
                    .importReview,
                    "importProfile",
                    label: labels.add,
                )
                .importReviewButton(prominent: false).disabled(!model.canImport)
                if offersActivation {
                    Button(labels.addAndActivate) { model.confirm(using: onImportAndConnect) }.wgexControl(
                        .importReview,
                        "importConnect",
                        label: labels.addAndActivate,
                    )
                    .importReviewButton(prominent: true).disabled(!model.canImport)
                }
                statusRow
            }
        }
        .navigationTitle(labels.title)
    }

    private var hookReview: some View {
        #if os(macOS)
            let canRun = true
        #else
            let canRun = false
        #endif
        return HookReviewSection(
            hooks: model.hooks, canRun: canRun, choice: model.hookChoice, didConvert: model.didConvertHooks,
            onConvert: { model.convertHooks() }, onChoose: { model.hookChoice = $0 },
        )
    }

    /// The line for each hook outcome present: kept but not run, removed (key material), removed (empty).
    public static func hookLines(for warnings: [ConfigDiagnostic]) -> [String] {
        let outcomes = Set(warnings.filter { $0.code == .ignoredHook }.map { $0.hookOutcome ?? .retained })
        return [
            outcomes.contains(.retained) ? EditorStrings.hookRetainedNotRun : nil,
            outcomes.contains(.removedKeyMaterial) ? EditorStrings.hookRemovedKeyMaterial : nil,
            outcomes.contains(.removedEmpty) ? EditorStrings.hookRemovedEmpty : nil,
        ].compactMap(\.self)
    }

    /// The same facts as the Mac review: destination, peers, addresses, routes, exclusions and DNS.
    private var summarySection: some View {
        let summary = model.summary
        return Section(ImportCopy.summaryTitle) {
            LabeledContent(ImportCopy.rowDestination, value: summary.destination)
            LabeledContent(ImportCopy.rowPeers, value: summary.servers)
            LabeledContent(MacStrings.tunnelAddress, value: summary.addresses)
            LabeledContent(MacStrings.routes, value: summary.routes)
            if let exclusions = summary.exclusions {
                LabeledContent(MacStrings.exclusions, value: exclusions)
            }
            LabeledContent(MacStrings.dns, value: summary.dns)
        }
    }

    /// Ready, saving, failed or added, each in its own words; a failure keeps its reason and the owner's message.
    @ViewBuilder private var statusRow: some View {
        switch model.saveState {
        case .saving:
            HStack { ProgressView(); Text(ImportCopy.saving) }
        case let .failed(reason):
            Text("\(reason) \(ImportCopy.retry)")
        case .saved:
            Text(ImportCopy.saved)
        case .idle:
            if model.canImport { Text(ImportCopy.ready) }
        }
        if let operationMessage, model.saveState != .failed(operationMessage) {
            Text(operationMessage)
        }
    }
}

private extension View {
    /// Add and Add and Activate: system bordered and bordered-prominent buttons on iPhone and iPad, glass elsewhere.
    @ViewBuilder func importReviewButton(prominent: Bool) -> some View {
        #if os(iOS)
            if prominent {
                buttonStyle(.borderedProminent).prominentTint()
            } else {
                buttonStyle(.bordered)
            }
        #else
            if prominent {
                buttonStyle(.glassProminent).prominentTint()
            } else {
                buttonStyle(.glass)
            }
        #endif
    }
}

/// Shared import choice for a tunnel that carries IPv4 only, so IPv6 through the tunnel is not offered.
package struct ImportIPv6PolicyPicker: View {
    @Bindable package var model: ImportReviewModel

    package var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Picker(EditorStrings.ipv6, selection: $model.ipv6Policy) {
                Text(EditorStrings.blockIPv6).tag(IPv6Policy.blockOutside)
                Text(EditorStrings.allowIPv6).tag(IPv6Policy.allowOutside)
            }.wgexControl(.importReview, "ipv6", label: EditorStrings.ipv6)
            if model.ipv6Policy == .allowOutside {
                Text(MacStrings.ipv6OutsideTunnelConsequence).font(.footnote).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}
