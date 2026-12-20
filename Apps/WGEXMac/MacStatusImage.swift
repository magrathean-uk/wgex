// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import OSLog
    import WGEXUI

    /// The S-tunnel marks are 18 pt monochrome templates drawn in code (`MacStatusGlyph`): a solid centre with a keyhole
    /// when verified, an interrupted centre while pending, a return arrow while reconnecting, an open outline when idle,
    /// a slash when unprotected, an exclamation mark when blocked, a clock when paused and a question mark when unknown.
    public enum MacStatusImage {
        private static var cached: (MenuBarIconState, NSImage)?
        private static let log = Logger(subsystem: Bundle.main.bundleIdentifier ?? "com.magrathean.WGEXApp", category: "statusimage")

        /// Returns the same template until the mark changes; age updates allocate nothing.
        public static func make(for verdict: ProtectionVerdict) -> NSImage {
            make(for: verdict.menuBarIcon)
        }

        public static func make(for state: MenuBarIconState) -> NSImage {
            if let cached, cached.0 == state {
                return cached.1
            }
            let drawn = MacStatusGlyph.image(for: state)
            guard drawn.size.width > 0, drawn.size.height > 0 else {
                // Never blank: a generic, visibly neutral symbol, logged and not cached so a later call retries.
                log.fault("Menu bar image could not be drawn; using a stand-in: \(state.rawValue, privacy: .public)")
                let stand = NSImage(systemSymbolName: "questionmark.circle", accessibilityDescription: nil) ?? NSImage()
                stand.size = NSSize(width: 18, height: 18)
                stand.isTemplate = true
                return stand
            }
            cached = (state, drawn)
            return drawn
        }
    }
#endif
