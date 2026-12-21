// SPDX-License-Identifier: MIT
#if os(macOS)
    import Foundation
    import WGEXCore

    public extension MacShellModel {
        /// "Run anyway" for a saved tunnel: administrator authentication, then consent pinned to its exact hook text.
        func grantHooksConsent(_ profile: TunnelProfile) async throws {
            try await operations.hooks.grant(profile)
        }

        func revokeHooksConsent(_ id: UUID) async throws {
            try await operations.hooks.revoke(id)
        }

        /// What the daemon says about hook consent. A daemon that cannot answer is `.unknown`, never "off": the editor must not
        /// show hooks as off when it does not know.
        func hooksConsent(_ id: UUID) async -> HookConsentReading {
            do { return try await .known(operations.hooks.read(id)) } catch { return .unknown }
        }
    }
#endif
