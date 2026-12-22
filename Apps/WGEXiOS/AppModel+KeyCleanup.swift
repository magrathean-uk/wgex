// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import UIKit
import WGEXAppComposition
import WGEXCore
import WGEXUI

/// Tells the first launch after an install. The marker lives in the app's own defaults, which are deleted with the app; the
/// Keychain's items are not, so the marker's absence means any WGEX item found was left by an earlier install.
internal struct LaunchMarker: Sendable {
    internal var isSet: @Sendable () -> Bool
    internal var set: @Sendable () -> Void
    /// False before the first unlock after a restart, when the Keychain and the store cannot be trusted to answer.
    internal var protectedDataAvailable: @MainActor @Sendable () -> Bool

    private nonisolated static let key = "wgex.hasLaunchedBefore"

    internal static let system = LaunchMarker(
        isSet: { UserDefaults.standard.bool(forKey: key) },
        set: { UserDefaults.standard.set(true, forKey: key) },
        protectedDataAvailable: { UIApplication.shared.isProtectedDataAvailable },
    )
}

internal extension AppModel {
    /// On the first launch after an install: deletes WGEX's leftover Keychain items, only when the repository proves none is
    /// live (protected data available, the store read, no tunnel, no unreadable document, no journal entry). If that cannot
    /// be decided the marker stays unset and the next launch tries again; a store that holds a tunnel sets it without
    /// deleting anything, so nothing is ever deleted at any other time.
    func removeLeftoverKeysOnFirstLaunch() async {
        guard let profileRepository, let wipeKeychain, !launchMarker.isSet() else { return }
        switch await profileRepository.removeLeftoverKeys(
            protectedDataAvailable: launchMarker.protectedDataAvailable(), wipe: wipeKeychain,
        ) {
        case .removed, .notEmpty: launchMarker.set()
        case .undecided: break
        }
    }

    func keyIsMissing(_ id: UUID) -> Bool { keysMissing.contains(id) }
}
