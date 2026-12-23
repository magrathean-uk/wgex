// SPDX-License-Identifier: MIT

import SwiftUI
#if os(macOS)
    import AppKit
#else
    import UIKit
#endif

package extension Color {
    /// A colour that resolves to the pair's light or dark value with the appearance, on every platform (including tvOS,
    /// which has no `init(sheet:)`). The Mac and iPhone `init(sheet:)` produce the same values.
    nonisolated init(adaptive pair: DesignSheet.Pair) {
        #if os(macOS)
            self.init(nsColor: NSColor(name: nil) { appearance in
                let colour = pair.value(dark: appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua)
                return NSColor(srgbRed: colour.red, green: colour.green, blue: colour.blue, alpha: colour.opacity)
            })
        #else
            self.init(uiColor: UIColor { traits in
                let colour = pair.value(dark: traits.userInterfaceStyle == .dark)
                return UIColor(red: colour.red, green: colour.green, blue: colour.blue, alpha: colour.opacity)
            })
        #endif
    }
}

package extension View {
    /// The fill of a system prominent button, which goes with the white label the system gives it in both appearances.
    func prominentTint() -> some View {
        tint(Color(adaptive: DesignSheet.Colours.accentFill))
    }
}
