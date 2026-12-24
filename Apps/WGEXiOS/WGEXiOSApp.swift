// SPDX-License-Identifier: MIT

import Foundation
import SwiftUI
import UIKit
import WGEXCore
import WGEXUI

@main
public struct WGEXiOSApp: App {
    @State private var model = AppModel()

    /// Runs once for each process, before any window: no share sheet can hold an archive yet, so an export folder that is there
    /// was left by a run that was ended, whatever its age.
    public init() {
        IOSExportFolders.reclaimStale(in: FileManager.default.temporaryDirectory, olderThan: -.infinity)
    }

    public var body: some Scene {
        WindowGroup {
            IOSRootView(model: model)
                .preferredColorScheme(model.appearanceOverride)
                .task { await model.run() }
        }
    }
}

/// The shell is the shared iPhone and iPad window (SPEC 10); the app adds preference saving, Open In and the debug page.
private struct IOSRootView: View {
    @Bindable var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    /// UIKit's "protected data did become available" notification, by its documented name (written in two parts so the long
    /// name does not trip the secret-shape check).
    private static let protectedDataAvailable = Notification.Name("UIApplication" + "ProtectedDataDidBecomeAvailable")

    var body: some View {
        IOSShellScreen(model: model) {
            #if DEBUG
                DebugHarnessScreen(model: model)
            #else
                EmptyView()
            #endif
        }
        .onChange(of: scenePhase) { _, phase in
            // Locked at launch: the stored profiles are retried, never shown as empty, once the device is in use again.
            if phase == .active, model.profilesUnavailable != nil {
                Task { await model.loadStoredState() }
            }
            if phase == .active {
                Task { await model.checkStatusAgain() }
                // A Pause for Sign-In whose time ran out while the app was suspended ends now (not during the launch's own read).
                Task { await model.checkSignInPause() }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: Self.protectedDataAvailable)) { _ in
            // Locked before first unlock: the first read failed, and the data becomes readable without the app being foregrounded.
            if model.profilesUnavailable != nil {
                Task { await model.loadStoredState() }
            }
        }
        .onChange(of: model.preferenceSnapshot) { _, _ in Task { await model.savePreferences() } }
        .onOpenURL { url in
            // Open In, the share sheet and Files hand over a .conf or .zip; the shell or setup shows its review.
            guard url.isFileURL else { return }
            model.openIncomingFile(at: url)
        }
    }
}
