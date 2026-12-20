// SPDX-License-Identifier: MIT

import SwiftUI

/// Layout decisions of the iPhone and iPad form, kept free of UIKit so host tests can pin them.
public nonisolated enum IOSFormLayout {
    /// The least room, in points, a field keeps for its text (inside the box's insets) before its label moves above it.
    public static let minimumFieldText: CGFloat = 160

    /// True when a row `rowWidth` points wide cannot give a field `minimumFieldText` beside its label column: the label
    /// then stacks above the field, which takes the row's full width. Wider rows keep the two-column grid.
    public static func stacksLabel(
        rowWidth: CGFloat, labelColumn: CGFloat = IOSDesignScale.Grid.labelColumn,
        columnGap: CGFloat = IOSDesignScale.Grid.columnGap, fieldInset: CGFloat = IOSDesignScale.Grid.fieldInset,
    ) -> Bool {
        guard rowWidth > 0 else { return false }
        return rowWidth - labelColumn - columnGap - 2 * fieldInset < minimumFieldText
    }

    /// The editor's text size from which Edit leaves the crowded navigation bar (beside Cancel and Save) for the Servers
    /// heading, next to the servers it reorders.
    public static let editMovesBelow = DynamicTypeSize.xxxLarge

    /// True while Edit stays in the navigation bar: ordinary text sizes, and never when the bar is already crowded.
    public static func editStaysInBar(typeSize: DynamicTypeSize) -> Bool {
        typeSize < editMovesBelow
    }

    /// The tunnel count from which the first screen also offers Add in its navigation bar, so a long list does not
    /// make the user scroll to the Add row at its end. Shorter lists, and the empty one, have Add in view already.
    public static let longListCount = 8

    public static func offersToolbarAdd(tunnelCount: Int) -> Bool {
        tunnelCount >= longListCount
    }

    /// The width of the centred form: the grid's form width, or the whole row when the window is narrower. A wide editor
    /// keeps this line length.
    public static func formWidth(available: CGFloat) -> CGFloat {
        min(max(available, 0), IOSDesignScale.Grid.formMaxWidth)
    }
}
