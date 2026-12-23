// SPDX-License-Identifier: MIT

import SwiftUI

/// Semantic state colours (plan 06 §2). Each protection and transport state takes one named colour of the
/// ``DesignSheet`` (``sheetColour``), the same colour the Mac and iPhone pages use for that state, so shared components
/// and pages agree in light and dark. Only `unknown` stays a system colour (`.secondary`). Text and glyphs on a fill use
/// ``foreground``: the sheet's `onAccent` pair, or an asset-catalogue override where that pair is below 4.5:1.
/// `ContrastTests` measures every pair.
///
/// Television: tvOS uses the same colours, glyphs and wording. Its only departures are layout (focus, ten-foot sizes),
/// never a different colour role.
public nonisolated enum StateColor: String, CaseIterable, Sendable, Hashable {
    /// Traffic flows through a verified tunnel.
    case protected
    /// Traffic outside the tunnel is blocked.
    case blocked
    /// Traffic can leave outside the tunnel.
    case unprotected
    /// Nothing can be claimed; also every stale presentation.
    case unknown
    /// Transport and in-progress activity; never a protection claim.
    case transport

    /// Default foreground on a state fill: the sheet's `onAccent` (white in light, near-black in dark), which clears
    /// 4.5:1 on every sheet state colour in both appearances.
    public static let defaultForeground = Color(adaptive: DesignSheet.Colours.onAccent)

    /// The named ``DesignSheet/Colours`` entry this state uses, or `nil` for `unknown`, which uses the system secondary.
    public var sheetColourName: String? {
        switch self {
        case .protected: "success"
        case .blocked: "caution"
        case .unprotected: "error"
        case .transport: "accent"
        case .unknown: nil
        }
    }

    /// The sheet colour pair for ``sheetColourName``.
    public var sheetColour: DesignSheet.Pair? {
        sheetColourName.flatMap { DesignSheet.Colours.all[$0] }
    }

    /// Whether the token claims a protection outcome (green, orange or red).
    public var isProtectionColour: Bool {
        switch self {
        case .protected, .blocked, .unprotected:
            true
        case .unknown, .transport:
            false
        }
    }

    /// The fill: the sheet's success, caution, error or accent colour, or `.secondary` for unknown.
    public var color: Color {
        sheetColour.map { Color(adaptive: $0) } ?? .secondary
    }

    /// Colour for small plain text. The sheet colours already clear 4.5:1 on the page and card backgrounds in both
    /// appearances, so they are used as they are; `unknown` uses the quieter label colour.
    public func labelColor(for scheme: ColorScheme) -> Color {
        if self == .unknown {
            #if os(macOS)
                return MacDesign.label2
            #else
                return .secondary
            #endif
        }
        return color
    }

    /// Name of the asset-catalogue colour set that overrides ``foreground``, if any.
    public var foregroundOverrideName: String? {
        switch self {
        case .unknown:
            "StateUnknownForeground"
        case .protected, .blocked, .unprotected, .transport:
            nil
        }
    }

    /// Text and glyph colour on a ``color`` fill.
    public var foreground: Color {
        if let name = foregroundOverrideName {
            Color(name, bundle: .module)
        } else {
            Self.defaultForeground
        }
    }

    /// Spoken and written name of the colour's meaning, never used on its own.
    public var meaning: String {
        switch self {
        case .protected: "Protected"
        case .blocked: "Blocked"
        case .unprotected: "Unprotected"
        case .unknown: "Unknown"
        case .transport: "Transport"
        }
    }
}
