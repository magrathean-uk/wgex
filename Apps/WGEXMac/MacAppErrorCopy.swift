// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    import WGEXProfileStore
    import WGEXUI

    /// App-only adapters keep storage and daemon dependencies outside the UI library.
    public nonisolated enum MacAppErrorCopy {
        /// Selects fixed copy without rendering associated payloads or system descriptions.
        public static func resolve(_ error: any Error) -> MacErrorCopy {
            if let failure = error as? MacDaemonOperationFailure {
                return failure.copy
            }
            if let error = error as? DaemonError {
                return daemon(error)
            }
            if let error = error as? DaemonClientError {
                switch error {
                case .appTooOld: return MacErrorCopy(.appTooOld)
                case .serviceOutdated: return MacErrorCopy(.serviceOutdated)
                }
            }
            if let error = error as? ProfileStoreError {
                return profileStore(error)
            }
            if let error = error as? SecretStoreError {
                return secretStore(error)
            }
            if let error = error as? MacImportSources.Failure {
                switch error {
                case .invalid, .unsupported, .tooLarge: return MacErrorCopy(.importSource)
                }
            }
            // The app's own files are there and cannot be read.
            if let error = error as? CocoaError, [.fileReadNoPermission, .fileReadUnknown].contains(error.code) {
                return MacErrorCopy(.store)
            }
            return MacErrorCopy(error: error)
        }

        /// Explains a finite daemon protection reason without exposing protocol payloads.
        public static func resolve(_ reason: DaemonProtectionReason) -> MacErrorCopy {
            switch reason {
            case .dnsUnverified: MacErrorCopy(.dnsUnverified)
            }
        }

        /// Offers secure install for repairable bundle and wrapping-key refusals.
        public static func resolve(_ reason: SecureInstallReport.Reason) -> MacErrorCopy {
            switch reason {
            case .aclWritable, .wrappingKeyUnavailable, .wrappingKeyRepairFailed, .bundleWritable,
                 .notRootOwned: MacErrorCopy(.secureRequired)
            case .notInApplications, .wrongBundle, .identityMismatch, .inspectionFailed: MacErrorCopy(.service)
            }
        }

        // Exhaustive wire taxonomy, as the former CLI classifier.
        // swiftlint:disable:next cyclomatic_complexity
        private static func daemon(_ error: DaemonError) -> MacErrorCopy {
            switch error {
            case .malformedMessage, .messageTooLarge, .unsupportedProtocolVersion, .handshakeRequired: MacErrorCopy(.protocolMismatch)
            case .notAuthorised, .unauthorised: MacErrorCopy(.permission)
            case .downgradeDetected: MacErrorCopy(.downgrade)
            case .appTooOld: MacErrorCopy(.appTooOld)
            case .secureInstallRequired: MacErrorCopy(.secureRequired)
            case .protectionUnknown("captiveLockdown"): MacErrorCopy(.signInLockdown)
            case let .protectionUnknown(reason):
                if let reason = DaemonProtectionReason(rawValue: reason) {
                    resolve(reason)
                } else {
                    MacErrorCopy(.service)
                }
            case .disconnected, .uninstallFailed: MacErrorCopy(.service)
            case .onDemandNotConfigured: MacErrorCopy(.onDemandNotConfigured)
            // The shell asks about the trial instead (M04-T37); the copy is only a fallback.
            case .busy, .cutoverArmed, .cutoverTrialChanged, .rateLimited, .staleGeneration, .subscriptionLimit: MacErrorCopy(.busy)
            case .profileNotFound, .secretsUnavailable, .anotherTunnelActive, .recovering, .multipleBootProfiles, .tunnel:
                MacErrorCopy(tunnel: error.tunnelError)
            }
        }

        private static func profileStore(_ error: ProfileStoreError) -> MacErrorCopy {
            switch error {
            case .notFound: MacErrorCopy(.missingProfile)
            case .invalidDocument: MacErrorCopy(.store)
            case .invalidMigration, .unsupportedVersion: MacErrorCopy(.document)
            case .system: MacErrorCopy(.store)
            }
        }

        private static func secretStore(_ error: SecretStoreError) -> MacErrorCopy {
            switch error {
            case .locked, .notFound, .unavailable: MacErrorCopy(.secrets)
            case .duplicate, .system: MacErrorCopy(.store)
            }
        }
    }
#endif
