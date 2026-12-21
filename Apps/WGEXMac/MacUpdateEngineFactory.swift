// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS)
    import Foundation

    /// Debug and Lab builds never check for updates: the Sparkle engine is not compiled into them (ADR-020).
    internal enum MacUpdateEngineFactory {
        @MainActor
        internal static func make(controller: MacUpdateController, bundle: Bundle) -> any MacUpdateEngine? {
            #if DEBUG || WGEX_LAB_BUILD
                nil
            #else
                MacSparkleEngine(controller: controller, bundle: bundle)
            #endif
        }
    }
#endif
