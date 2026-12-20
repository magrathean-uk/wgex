// SPDX-License-Identifier: MIT

import SwiftUI
import Testing
import WGEXUI

private struct IOSFormLayoutTests {
    @Test func `a compact phone row stacks its label and a roomy row keeps two columns`() {
        // 375 pt list less the 16 pt margins and 12 pt card padding each side leaves about 295 pt: too little beside 112 pt.
        #expect(IOSFormLayout.stacksLabel(rowWidth: 295))
        #expect(IOSFormLayout.stacksLabel(rowWidth: 280))
        #expect(!IOSFormLayout.stacksLabel(rowWidth: 420))
        #expect(!IOSFormLayout.stacksLabel(rowWidth: 560))
    }

    @Test func `an unmeasured row and a grown label column behave`() {
        #expect(!IOSFormLayout.stacksLabel(rowWidth: 0))
        #expect(!IOSFormLayout.stacksLabel(rowWidth: 420, labelColumn: 112))
        #expect(IOSFormLayout.stacksLabel(rowWidth: 420, labelColumn: 240))
    }

    @Test func `the stacking threshold leaves the minimum text room`() {
        let edge = IOSFormLayout.minimumFieldText + 112 + IOSDesignScale.Grid.columnGap + 2 * IOSDesignScale.Grid.fieldInset
        #expect(!IOSFormLayout.stacksLabel(rowWidth: edge))
        #expect(IOSFormLayout.stacksLabel(rowWidth: edge - 1))
    }

    @Test func `Edit leaves the bar at large text sizes and stays at ordinary ones`() {
        #expect(IOSFormLayout.editStaysInBar(typeSize: .large))
        #expect(IOSFormLayout.editStaysInBar(typeSize: .xxLarge))
        #expect(!IOSFormLayout.editStaysInBar(typeSize: .xxxLarge))
        #expect(!IOSFormLayout.editStaysInBar(typeSize: .accessibility3))
    }

    @Test func `a wide editor keeps its line length and a narrow one uses the window`() {
        #expect(IOSFormLayout.formWidth(available: 1024) == 560)
        #expect(IOSFormLayout.formWidth(available: 375) == 375)
        #expect(IOSFormLayout.formWidth(available: -5) == 0)
    }

    @Test func `short and long lists both offer Add`() {
        #expect(!IOSFormLayout.offersToolbarAdd(tunnelCount: 0)) // the empty state and the Add row are in view
        #expect(!IOSFormLayout.offersToolbarAdd(tunnelCount: IOSFormLayout.longListCount - 1))
        #expect(IOSFormLayout.offersToolbarAdd(tunnelCount: IOSFormLayout.longListCount))
        #expect(IOSFormLayout.offersToolbarAdd(tunnelCount: 40))
    }
}
