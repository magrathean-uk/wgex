// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import SwiftUI
import WGEXCore
import WGEXUI

@main
internal struct WGEXTVApp: App {
    @State private var model = TVAppModel()
    internal var body: some Scene {
        WindowGroup { TVRootView(model: model) }
    }
}

private struct TVRootView: View {
    @Bindable internal var model: TVAppModel
    @State private var route: AddRoute?
    @State private var pairing: TVPairingModel?
    @State private var tab = 0
    @State private var saveRevision = 0
    private enum AddRoute: String, Identifiable {
        case pairing, paste
        var id: String {
            rawValue
        }
    }

    internal var body: some View {
        Group {
            if !model.settings.privacyAccepted {
                TVFirstRunScreen(settings: $model.settings, capability: model.capability) {
                    Task { await model.saveSettings() }
                }
            } else {
                TabView(selection: $tab) {
                    Tab("Connection", systemImage: "shield", value: 0) {
                        NavigationStack {
                            if model.profiles.isEmpty {
                                empty
                            } else {
                                TVConnectionScreen(
                                    name: model.selected?.name ?? "Choose a profile",
                                    status: model.status,
                                    settings: model.settings,
                                    capability: model.capability,
                                    sampledAt: model.sampledAt,
                                    busy: model.busy,
                                ) { action in Task { await model.perform(action) } }
                            }
                        }
                    }
                    Tab("Profiles", systemImage: "square.grid.2x2", value: 1) {
                        NavigationStack {
                            TVProfilesScreen(
                                profiles: model.profiles,
                                selectedID: model.selectedID,
                                status: model.status,
                                capability: model.capability,
                                sampledAt: model.sampledAt,
                                busy: model.busy,
                                onAction: { profile, action in Task { await model.perform(action, on: profile); tab = 0 } },
                                onEdit: { profile in Task { await model.openEditor(profile) } },
                                onDelete: { profile in Task { await model.delete(profile) } },
                                onPair: openPairing,
                                onPaste: { route = .paste },
                            )
                        }
                    }
                    Tab("Settings", systemImage: "gear", value: 2) {
                        NavigationStack {
                            TVSettingsScreen(settings: $model.settings, flags: $model.flags, capability: model.capability)
                                .disabled(model.busy)
                            #if DEBUG
                                .toolbar {
                                    NavigationLink("Debug harness") { TVDebugScreen(model: model) }
                                }
                            #endif
                        }
                    }
                }
            }
        }
        .modifier(TVNotice(capability: model.capability, message: model.message))
        .task { await model.run() }
        .onChange(of: model.settings) { _, _ in Task { await model.saveSettings() } }
        .onChange(of: model.flags) { _, _ in Task { await model.saveSettings() } }
        .sheet(item: $route, onDismiss: { model.paste.clear() }) { value in
            NavigationStack {
                Group {
                    if value == .pairing, let pairing {
                        TVPairingScreen(model: pairing, isSample: model.usesTemporaryStore)
                    } else {
                        TVPasteImportScreen(model: model.paste, existing: model.profiles) { profile, keys, connect in
                            try model.stageImport(profile, keys: keys, connect: connect)
                            saveRevision += 1
                        }
                    }
                }
                .task(id: saveRevision) {
                    if await model.finishStagedImport() {
                        route = nil; tab = 0
                    }
                }
                .toolbar { Button("Done") { route = nil } }
            }
            .modifier(TVNotice(capability: model.capability, message: model.message))
        }
        .sheet(isPresented: Binding(get: { model.editor != nil }, set: {
            if !$0 {
                model.editor = nil
            }
        })) {
            NavigationStack {
                if let editor = model.editor {
                    // Staging only copies the keys; the editor stays dirty until the awaited commit has persisted.
                    ProfileEditorForm(model: editor, onSave: { profile, keys in
                        try model.stageImport(profile, keys: keys, connect: false, applyDefaults: false)
                        guard await model.finishStagedImport() else {
                            throw EditorSaveRejected(message: model.message ?? "The profile could not be saved. Review it and try again.")
                        }
                    }, onCancel: { model.editor = nil })
                        .focusSection()
                }
            }
            // The editor shows its own failures.
            .modifier(TVNotice(capability: model.capability, message: nil))
        }
    }

    private var empty: some View {
        TVEmptyProfilesScreen(capability: model.capability, onPair: openPairing, onPaste: { route = .paste })
    }

    private func openPairing() {
        if model.usesTemporaryStore {
            pairing = TVPairingModel(receiver: TVFakePairingReceiver(value: TVPairingSnapshot(
                payload: "wgex-pair://v2/00000000-0000-0000-0000-000000000001/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            )))
        } else {
            pairing = TVPairingModel(receiver: TVPairingAdapter(app: model))
        }
        route = .pairing
    }
}

/// What this build can do and how the last request ended, below the content of the screen or sheet it is applied to. A sheet
/// covers the screen under it, so each carries its own.
private struct TVNotice: ViewModifier {
    internal let capability: TVCapability
    internal let message: String?

    internal func body(content: Content) -> some View {
        content.safeAreaInset(edge: .bottom) {
            VStack {
                Label(capability.notice, systemImage: "info.circle").font(.footnote).accessibilityIdentifier("tv.capabilityNotice")
                if let message {
                    Text(message).accessibilityIdentifier("tv.operationMessage")
                }
            }
            .frame(maxWidth: .infinity).padding().background(.regularMaterial)
        }
    }
}
