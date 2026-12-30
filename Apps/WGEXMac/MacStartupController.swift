// SPDX-License-Identifier: MIT

#if os(macOS)
    import WGEXCore
    import WGEXUI

    /// Coordinates the daemon intent and system login item before publishing a cached choice.
    @MainActor
    public final class MacStartupController {
        private let saveDaemon: (TunnelProfile, MacStartupOption) async throws -> Void
        private let setLoginItem: (Bool) async throws -> Void
        private let saveDocument: (TunnelProfile) async throws -> Void
        private let loadProfiles: () async throws -> [TunnelProfile]
        private let keepsLoginItem: () async -> Bool

        /// True while a save of the tunnel changes startup: the caller's profile then holds the options to go back to, and the
        /// stored document is the one that save wrote and will undo itself.
        // swiftformat:disable:next redundantInternal
        @TaskLocal internal nonisolated static var isSavingTunnel = false

        /// Injects daemon, login-item and storage operations.
        public init(
            saveDaemon: @escaping (TunnelProfile, MacStartupOption) async throws -> Void,
            setLoginItem: @escaping (Bool) async throws -> Void,
            saveDocument: @escaping (TunnelProfile) async throws -> Void,
            loadProfiles: @escaping () async throws -> [TunnelProfile] = { [] },
            keepsLoginItem: @escaping () async -> Bool = { false },
        ) {
            self.saveDaemon = saveDaemon; self.setLoginItem = setLoginItem; self.saveDocument = saveDocument
            self.loadProfiles = loadProfiles; self.keepsLoginItem = keepsLoginItem
        }

        /// Commits an exclusive startup choice, restoring the previous choice if a later step fails.
        public func save(_ profile: TunnelProfile, option: MacStartupOption) async throws {
            // One list answers both what is stored now and which other tunnels connect at login.
            let profiles = try await loadProfiles()
            // The option goes onto the stored document: a caller's cached copy may be older, and must not undo what is newer.
            // A failure puts it back.
            let stored = profiles.first { $0.id == profile.id } ?? profile
            var updated = stored
            updated.macOptions = option.profileOptions
            // The person's own "Open WGEX at login" choice keeps the item whatever the tunnels say.
            let keeps = await keepsLoginItem()
            let otherLogin = keeps || profiles.contains { $0.id != profile.id && $0.macOptions.autoConnectAtLogin }
            do {
                try await saveDaemon(updated, option)
                try await applyLoginItem(otherLogin || option == .login)
                try await saveDocument(updated)
            } catch {
                var restored = stored
                if Self.isSavingTunnel {
                    restored.macOptions = profile.macOptions
                }
                let previous = MacStartupOption(options: restored.macOptions)
                try? await saveDaemon(restored, previous)
                try? await applyLoginItem(otherLogin || previous == .login)
                try? await saveDocument(stored)
                throw error
            }
        }

        /// Deleting the final login profile also removes the app-wide login entry.
        public func synchronizeLoginItem() async throws {
            try await applyLoginItem(loginItemWanted())
        }

        /// The "Open WGEX at login" switch: on registers the item; off removes it unless a tunnel connects at login.
        public func setOpenAtLogin(_ enabled: Bool) async throws {
            let tunnels = try await loadProfiles().contains { $0.macOptions.autoConnectAtLogin }
            try await applyLoginItem(enabled || tunnels)
        }

        private func loginItemWanted() async throws -> Bool {
            let keeps = await keepsLoginItem()
            let tunnels = try await loadProfiles().contains { $0.macOptions.autoConnectAtLogin }
            return keeps || tunnels
        }

        private func applyLoginItem(_ enabled: Bool) async throws {
            do { try await setLoginItem(enabled) }
            catch ServiceError.system { throw MacWorkflowError.loginItem }
        }
    }
#endif
