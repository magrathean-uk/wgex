// SPDX-License-Identifier: MIT

import AppKit
import SwiftUI
import WGEXCore
import WGEXUI

@main
public struct WGEXMacApp: App {
    @State private var model: MacAppModel
    @NSApplicationDelegateAdaptor(MacApplicationDelegate.self) private var applicationDelegate

    public init() {
        let model = MacAppModel()
        _model = State(initialValue: model)
        applicationDelegate.activation = MacAppActivationCoordinator(
            isActive: { NSApplication.shared.isActive },
            activation: { loginLaunch in
                await model.start()
                model.startCLIRequests()
                await model.applicationActivated()
                if loginLaunch {
                    await model.shell.connectAtLogin()
                }
                await model.shell.returnedToApp()
            },
        )
        applicationDelegate.launch = { model.willFinishLaunching(event: $0) }
        applicationDelegate.finishLaunch = { model.didFinishLaunching(event: $0) }
        applicationDelegate.reopen = { model.reopenRequested(hasVisibleWindows: $0) }
        applicationDelegate.openFiles = { model.openFiles($0) }
        applicationDelegate.statusItem = MacStatusItemController(model: model)
        applicationDelegate.flush = { await model.uiWork?.flushPreferences() }
    }

    public var body: some Scene {
        applicationScenes.commands {
            CommandGroup(replacing: .appInfo) {
                MacAppCommands(model: model, kind: .about)
            }
            CommandGroup(after: .appInfo) {
                MacAppCommands(model: model, kind: .updates)
                MacAppCommands(model: model, kind: .help)
            }
            CommandGroup(replacing: .help) {
                MacAppCommands(model: model, kind: .help)
            }
            CommandGroup(replacing: .appSettings) {
                MacAppCommands(model: model, kind: .settings)
                MacAppCommands(model: model, kind: .setup)
            }
            CommandGroup(replacing: .newItem) {
                MacAppCommands(model: model, kind: .createEmpty)
                MacAppCommands(model: model, kind: .importTunnel)
                MacAppCommands(model: model, kind: .exportAll)
            }
            CommandMenu(MacStrings.tunnelMenu) {
                // One resolved command names the tunnel, the wording, the help and the availability the shortcut runs on.
                let command = model.shell.tunnelMenuCommand
                Button(command.title) { Task { await model.shell.toggleActiveConnection() } }
                    .keyboardShortcut("c", modifiers: [.command, .shift])
                    .help(command.help ?? "")
                    .disabled(!command.enabled)
                    .wgexControl(.main, "connectionCommand", label: command.title)
            }
            CommandGroup(replacing: .appTermination) {
                Button(MacStrings.quitCommandTitle(tunnelUp: model.shell.activeProfileID != nil)) {
                    model.quit()
                }
                .keyboardShortcut("q").help(MacStrings.quittingDoesNotDisconnectTheTunnel)
                .wgexControl(.main, "quitCommand", label: MacStrings.quitWGEX)
            }
            #if DEBUG
                CommandMenu("Debug") { MacDebugWindowCommand(model: model) }
            #endif
        }
    }

    @SceneBuilder private var applicationScenes: some Scene {
        Window(MacStrings.appName, id: "main") {
            MacMainScene(model: model)
        }
        .defaultLaunchBehavior(.suppressed)
        // A window open at logout is never brought back at login; the launch decision alone opens it.
        .restorationBehavior(.disabled)
        .defaultSize(width: 1100, height: 860)
    }
}

private struct MacMainScene: View {
    @Bindable private var model: MacAppModel
    init(model: MacAppModel) {
        self.model = model
    }

    var body: some View {
        MacMainWindowView(
            model: model.shell,
            edit: model.openEditor,
            export: model.openExport,
            exportAll: model.requestExportAll,
            addProfile: { model.routeWindow(.importTunnel); model.openImport() },
            paste: { model.routeWindow(.importTunnel); model.pasteImport() },
            acknowledgements: model.acknowledgements,
            revisit: { _ in model.shell.showsOnboarding = true },
            simulateApproval: model.simulateApproval,
        )
        .sheet(
            isPresented: $model.importing,
            onDismiss: model.importSheetDismissed,
        ) {
            MacImportScene(model: model)
        }
        .environment(\.macImportFromFile, MacWindowAction { [model] in
            model.routeWindow(.importTunnel); model.chooseImportFile()
        })
        .background {
            MacCancelShortcut(model: model)
        }
        .confirmationDialog(
            MacStrings.exportAllTitle, isPresented: $model.exportAllConfirming, titleVisibility: .visible,
        ) {
            Button(MacStrings.exportAllWithKeys, action: model.confirmExportAll)
                .wgexControl(.export, "confirmAll", label: MacStrings.exportAllWithKeys)
            Button(UserStrings.cancel, role: .cancel, action: model.cancelExportAll)
        } message: {
            Text(MacStrings.exportAllWarning)
        }
        .alert(MacStrings.export, isPresented: Binding(
            get: { model.exportAllMessage != nil },
            set: { shown in
                if !shown {
                    model.exportAllMessage = nil
                }
            },
        )) {
            Button(MacStrings.done) { model.exportAllMessage = nil }
        } message: {
            Text(model.exportAllMessage ?? "")
        }
        .macStatusTime(model.shell)
        .macSurfaceActivity { model.mainWindowVisibility($0) }
        .onChange(of: model.shell.preferences.showDockIcon) { model.applyDock() }
        .dropDestination(for: URL.self) { urls, _ in
            model.routeWindow(.importTunnel)
            model.startImport(urls)
            return !urls.isEmpty && !model.importSaving
        }
        .task {
            await model.start()
            model.presentInitialOnboarding()
        }
        .sheet(
            // Esc is "Finish Later": the run stays resumable. Programmatic hand-overs (Choose Files…) do not come through here.
            isPresented: Binding(get: { model.shell.showsOnboarding }, set: { shown in
                if shown { model.shell.showsOnboarding = true } else { model.shell.finishSetupLater() }
            }),
            onDismiss: model.setupSheetDismissed,
        ) {
            MacOnboardingSheet(model: model)
        }
        .modifier(MacDebugSheet(model: model))
        .sheet(isPresented: Binding(get: { model.editor != nil }, set: {
            if !$0 {
                model.closeEditor()
            }
        })) {
            MacEditorScene(model: model)
        }
        .sheet(isPresented: Binding(get: { model.exportModel != nil }, set: {
            if !$0 {
                model.closeExport()
            }
        })) {
            if let export = model.exportModel {
                // ExportSheet carries the one Done; dismissing the sheet calls `closeExport` through the binding above.
                NavigationStack { ExportSheet(model: export) }
                    .frame(width: 520, height: 460)
            }
        }
    }
}

/// Setup (SPEC 7) on the main window. Step 3's rows and a dropped file close setup; the window then runs them.
private struct MacOnboardingSheet: View {
    let model: MacAppModel
    var body: some View {
        MacOnboardingView(
            model: model.shell,
            finished: {
                model.shell.showsOnboarding = false
                model.shell.routeWindow(.manageTunnels)
            },
            addProfile: {
                model.leaveSetup(then: .chooseFile)
            },
            paste: {
                model.leaveSetup(then: .paste)
            },
            createEmpty: {
                model.leaveSetup(then: .createEmpty)
            },
            dropProfiles: { urls in
                model.leaveSetup(then: .drop(urls)); return !urls.isEmpty
            },
            simulateApproval: model.simulateApproval,
            chooseTunnelFiles: model.chooseMigrationFiles,
            importTunnelFiles: model.importMigrationFiles,
        )
        .macSurfaceActivity { model.uiWork?.visibility($0, surface: "onboarding", measures: false) }
        .task { await model.start() }
    }
}

private struct MacImportScene: View {
    @Bindable var model: MacAppModel
    var body: some View {
        MacImportSheet(
            reviews: model.importReviews,
            chooseFile: { model.chooseImportFile() }, paste: model.pasteImport,
            createEmpty: model.createEmptyTunnel, cancel: model.cancelImport,
            dropProfiles: { urls in model.startImport(urls); return !urls.isEmpty && !model.importSaving }, saving: model.importSaving,
            errorMessage: model.importErrorMessage,
            session: model.importSession, moveToTrash: model.moveImportSourcesToTrash, setTrashSelected: model.setTrashSelected,
            keepFiles: model.keepImportSources, waitingFiles: model.deferredImportFiles.count,
            confirm: { profile, secrets, connect, replacing in
                _ = try model.confirmImport(profile, secrets: secrets, connect: connect, replacing: replacing)
            },
            confirmAll: { _ = model.confirmAllImports(only: $0) },
            addOnly: model.setupImportHolds,
            awaitsSavedTunnels: model.awaitsSavedTunnels,
        )
    }
}

/// The Edit sheet (SPEC 6.3) for the editor the app model holds; the main window hosts it.
private struct MacEditorScene: View {
    let model: MacAppModel
    var body: some View {
        if let editor = model.editor {
            MacTunnelEditSheet(
                model: editor,
                onSave: model.saveEditor,
                onCancel: model.closeEditor,
                errorCopy: { MacAppErrorCopy.resolve($0).message },
                connectedNetwork: { await model.connectedNetwork() },
            )
            // The sheet's own state (the text of Edit as Text, keys included) belongs to one editor and never passes to another.
            .id(ObjectIdentifier(editor))
            .environment(\.macOpenAtLoginShell, model.shell)
        }
    }
}

private struct MacAppCommands: View {
    enum Kind { case about, settings, setup, createEmpty, importTunnel, exportAll, updates, help }
    let model: MacAppModel
    let kind: Kind
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        // Command views are built with the main menu before did-finish-launching, so this live environment action
        // is what the status item and the launch decision use; the App struct's own environment is never read.
        let _ = model.installWindowOpener { [openWindow] in
            openWindow(id: "main")
            NSApplication.shared.activate()
        }
        switch kind {
        case .about:
            Button(MacStrings.aboutWGEX) { show(.about) }
                .wgexControl(.main, "about", label: MacStrings.aboutWGEX)
        case .settings:
            Button(MacStrings.settingsCommand) { show(.settings) }
                .keyboardShortcut(",")
        case .setup:
            Button(MacStrings.setupCommand) { show(.setup) }
                .wgexControl(.main, "setup", label: MacStrings.setupCommand)
        case .createEmpty:
            // The New Tunnel sheet belongs to the main window, so the window comes first.
            Button(MacStrings.createEmptyTunnel) { show(.manageTunnels); model.openNewProfile() }
                .keyboardShortcut("n").disabled(!model.canCreateEmptyTunnel)
        case .importTunnel:
            // SPEC 6.1: the menu goes straight to the file picker; what it returns opens Review Tunnel in the window.
            Button(MacStrings.importTunnelsFromFile) {
                show(.importTunnel); model.chooseImportFile()
            }
            // ⌘I is the standard Get Info command, so Import takes ⇧⌘I (as Photos does).
            .keyboardShortcut("i", modifiers: [.command, .shift])
            .wgexControl(.main, "importCommand", label: MacStrings.importTunnelsFromFile)
        case .updates:
            // Absent in Debug and Lab builds and without a configured feed. A downloaded update waiting for a safe moment
            // or for an administrator turns the command into the install the user may approve now.
            if let command = model.updates.command {
                Button(command.title) { model.updates.runCommand() }
                    .disabled(!command.enabled)
            }
        case .help:
            // Report a Problem opens the GitHub issues page; Export Diagnostics writes a file the user attaches themselves.
            Button(MacStrings.reportAProblemEllipsis) { model.reportProblem() }
                .help(MacStrings.reportAProblemHelp)
            Button(MacStrings.exportDiagnosticsEllipsis) { model.showDiagnosticsExport() }
            Button(HelpCopy.privacyTitle) { model.showPrivacyPolicy() }
        case .exportAll:
            Button(MacStrings.exportAllTunnels) { model.requestExportAll(); show(.manageTunnels) }
                .disabled(model.shell.profiles.isEmpty || model.exportAllRunning)
                .wgexControl(.main, "exportAllCommand", label: MacStrings.exportAllTunnels)
        }
    }

    private func show(_ entry: MacWindowEntryPoint) {
        model.requestWindow(entry) { openWindow(id: "main") }
    }
}

/// Only the key main window without a sheet registers the connection-cancel shortcut.
private struct MacCancelShortcut: View {
    let model: MacAppModel
    @Environment(\.wgexSurfaceAnimating) private var isKey

    var body: some View {
        if isKey, !model.shell.showsOnboarding, !model.importing, model.editor == nil, model.exportModel == nil,
           model.shell.canCancelOperation
        {
            Button(UserStrings.cancel) { Task { await model.shell.cancelOperation() } }
                .keyboardShortcut(".", modifiers: .command)
                .wgexControl(.main, "cancel", label: UserStrings.cancel)
                .hidden()
        }
    }
}
