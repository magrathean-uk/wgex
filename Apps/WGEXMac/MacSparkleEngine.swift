// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS) && !DEBUG && !WGEX_LAB_BUILD
    import Foundation
    import Sparkle
    import WGEXPolicy

    /// Sparkle (the version in Toolchain.lock) behind ``MacUpdateEngine``. Release builds only. The feed URL and EdDSA public key
    /// come from the bundle (build settings WGEX_SPARKLE_FEED_URL and WGEX_SPARKLE_PUBLIC_ED_KEY); without a valid pair there is no
    /// engine and nothing is started. Sparkle verifies every download against the key before it extracts anything.
    @MainActor
    internal final class MacSparkleEngine: NSObject, MacUpdateEngine, SPUUpdaterDelegate {
        private weak var controller: MacUpdateController?
        private var sparkle: SPUStandardUpdaterController?
        /// The one feed this build accepts, validated at init; Sparkle never reads another (user defaults, Info.plist drift).
        private let feed: URL
        private var canCheckObservation: NSKeyValueObservation?

        internal init?(controller: MacUpdateController, bundle: Bundle) {
            guard let configuration = UpdateFeedConfiguration(
                feed: bundle.object(forInfoDictionaryKey: "SUFeedURL") as? String,
                publicEDKey: bundle.object(forInfoDictionaryKey: "SUPublicEDKey") as? String,
            ) else { return nil }
            feed = configuration.feed
            self.controller = controller
            super.init()
            let standard = SPUStandardUpdaterController(startingUpdater: false, updaterDelegate: self, userDriverDelegate: self)
            sparkle = standard
            canCheckObservation = standard.updater.observe(\.canCheckForUpdates) { [weak controller] _, _ in
                Task { @MainActor in controller?.refreshCanCheck() }
            }
            // A feed URL saved in the user defaults (the deprecated setFeedURL) would outrank Info.plist; remove it first.
            _ = standard.updater.clearFeedURLFromUserDefaults()
            standard.startUpdater()
        }

        internal var canCheckForUpdates: Bool { sparkle?.updater.canCheckForUpdates ?? false }

        internal var automaticChecks: Bool {
            get { sparkle?.updater.automaticallyChecksForUpdates ?? false }
            set {
                sparkle?.updater.automaticallyChecksForUpdates = newValue
                if newValue { sparkle?.updater.automaticallyDownloadsUpdates = true }
            }
        }

        internal func checkForUpdates() {
            sparkle?.checkForUpdates(nil)
        }

        // MARK: SPUUpdaterDelegate

        /// The update is downloaded and will install when WGEX quits. Sparkle calls this only where it could start its installer
        /// silently, so never for a root-owned bundle (see the user driver delegate below). Taking control (returning true)
        /// lets the controller run the block at an idle moment or on the user's say; Sparkle still installs on quit either way.
        internal func updater(
            _: SPUUpdater, willInstallUpdateOnQuit item: SUAppcastItem, immediateInstallationBlock: @escaping () -> Void,
        ) -> Bool {
            controller?.updateReady(version: item.displayVersionString, install: immediateInstallationBlock)
            return controller != nil
        }

        /// Always the validated feed, whatever the defaults or the plist say.
        internal func feedURLString(for _: SPUUpdater) -> String? { feed.absoluteString }

        /// Sparkle's own window (the manual check) installs from its Install button without asking the controller. The relaunch
        /// is held while the policy waits even with the user's OK, which only an armed trial does, and runs from the controller.
        internal func updater(
            _: SPUUpdater, shouldPostponeRelaunchForUpdate _: SUAppcastItem, untilInvokingBlock installHandler: @escaping () -> Void,
        ) -> Bool {
            controller?.postponeRelaunch(installHandler) ?? false
        }
    }

    /// A scheduled update that needs Sparkle's window: after secure install its installer needs an administrator, so the silent
    /// flow ends with "authorise later" and Sparkle asks to show the update. WGEX offers it in its menus instead of letting a
    /// window open by itself; the menu command is a check by the user, and Sparkle then brings its window forward.
    extension MacSparkleEngine: SPUStandardUserDriverDelegate {
        internal nonisolated var supportsGentleScheduledUpdateReminders: Bool { true }

        internal nonisolated func standardUserDriverShouldHandleShowingScheduledUpdate(
            _: SUAppcastItem, andInImmediateFocus _: Bool,
        ) -> Bool { false }

        internal nonisolated func standardUserDriverWillHandleShowingUpdate(
            _ handleShowingUpdate: Bool, forUpdate update: SUAppcastItem, state _: SPUUserUpdateState,
        ) {
            guard !handleShowingUpdate else { return }
            let version = update.displayVersionString
            Task { @MainActor in self.controller?.updateOffered(version: version) }
        }

        internal nonisolated func standardUserDriverWillFinishUpdateSession() {
            Task { @MainActor in self.controller?.updateOfferEnded() }
        }
    }
#endif
