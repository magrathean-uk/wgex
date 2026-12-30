// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore
    import WGEXProfileStore
    import WGEXUI

    /// Serial preference-file persistence shared by the app composition.
    @MainActor
    public final class MacPersistence {
        /// The public profile and settings store.
        public let store: ProfileStore
        private let extraURL: URL
        /// Set once an uninstall removes the app's data: a later save would recreate the deleted container. Only setting WGEX up
        /// again (`resumeWrites`) clears it.
        public private(set) var writesSuspended = false
        private var activeSaves = 0
        private var drained: [CheckedContinuation<Void, Never>] = []
        private var hasLoaded = false
        /// The first load failed, so the app holds defaults in place of the stored preferences. Nothing is saved until a read
        /// succeeds.
        private var holdsDefaults = false
        /// Hands the app the stored preferences when a save could read them after all.
        public var restored: ((MacPreferences) -> Void)?
        /// Uses an app-specific container; tests pass session scratch. The Mac admits tunnels saved without an address or a
        /// server (DEC-088); they load like any other and are never installed in the daemon until complete.
        public init(container: URL, simulated _: Bool) {
            store = ProfileStore(container: container, admitsIncomplete: true)
            extraURL = container.appendingPathComponent("mac-preferences.json")
        }

        /// Loads cached daemon settings and scene preferences independently of profile enumeration. Only a file that is not
        /// there means defaults; one that cannot be read throws.
        public func load() async throws -> MacPreferences {
            do {
                let preferences = try await read()
                hasLoaded = true
                return preferences
            } catch {
                holdsDefaults = !hasLoaded
                throw error
            }
        }

        /// Persists the current acknowledged cache and app-only preferences. After `suspendWrites()` it writes nothing.
        /// After a failed load it reads again first and throws, writing nothing, while that still fails. Once it succeeds,
        /// `preferences` replace only those stored values that they changed from the defaults.
        public func save(_ preferences: MacPreferences) async throws {
            guard !writesSuspended else { return }
            activeSaves += 1
            defer { saveEnded() }
            var preferences = preferences
            if holdsDefaults {
                let stored = try await read()
                holdsDefaults = false
                hasLoaded = true
                preferences = preferences.changes(appliedTo: stored)
                restored?(stored)
            }
            try await store.saveSettings(SettingsDocument(macGlobal: preferences.global))
            try FileManager.default.createDirectory(at: extraURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            try JSONEncoder().encode(preferences).write(to: extraURL, options: .atomic)
        }

        private func read() async throws -> MacPreferences {
            var preferences = MacPreferences()
            if let data = try ProfileStore.ifPresent({ try Data(contentsOf: extraURL) }) {
                do { preferences = try JSONDecoder().decode(MacPreferences.self, from: data) }
                catch {
                    // A damaged file will never read: it is kept under another name, so that later saves are not held back.
                    try ProfileStore.setAside(extraURL)
                    throw error
                }
            }
            // A damaged daemon cache must not discard successfully decoded app-only preferences. One that cannot be read
            // right now is not damaged, and must not be written over.
            do { preferences.global = try await store.loadSettings().macGlobal }
            catch let error as CocoaError { throw error }
            catch {}
            return preferences
        }

        /// Refuses every later save and returns once the saves already writing have finished (M05-T10), so removing the
        /// container afterwards leaves nothing behind for a pending or debounced preference write to recreate.
        public func suspendWrites() async {
            writesSuspended = true
            guard activeSaves > 0 else { return }
            await withCheckedContinuation { drained.append($0) }
        }

        /// WGEX is set up again after an uninstall that did not finish: preferences are kept from here on.
        public func resumeWrites() {
            writesSuspended = false
        }

        private func saveEnded() {
            activeSaves -= 1
            guard activeSaves == 0 else { return }
            let waiting = drained
            drained = []
            for continuation in waiting {
                continuation.resume()
            }
        }
    }

    // swiftformat:disable:next redundantInternal
    internal extension MacAppModel {
        /// Stored preferences that could not be read at launch show as soon as a save reads them.
        func takeUpRestoredPreferences() {
            persistence.restored = { [weak self] stored in
                guard let self else { return }
                shell.preferences = shell.preferences.changes(appliedTo: stored)
                applyDock()
            }
        }
    }

    public extension MacPreferences {
        /// `stored`, with every value of these preferences that is not the default: what was chosen while `stored` was unread.
        func changes(appliedTo stored: MacPreferences) -> MacPreferences {
            let defaults = MacPreferences()
            var result = stored
            if global != defaults.global { result.global = global }
            if onboardingComplete != defaults.onboardingComplete { result.onboardingComplete = onboardingComplete }
            if showDockIcon != defaults.showDockIcon { result.showDockIcon = showDockIcon }
            if openAtLogin != defaults.openAtLogin { result.openAtLogin = openAtLogin }
            if migration != defaults.migration { result.migration = migration }
            return result
        }
    }

#endif
