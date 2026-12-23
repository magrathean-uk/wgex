// SPDX-License-Identifier: MIT

import XCTest

/// UI tests launch the app. This bundle is for a lab guest only (hard rule: WGEX.app is never launched on the host), and
/// no recipe runs it yet; iOS and tvOS run in simulators.
public final class WGEXMacUITests: XCTestCase {
    /// A window is on screen after launch (onboarding or the main window).
    @MainActor
    public func testAppPresentsAWindow() {
        let app = XCUIApplication()
        app.launchArguments = ["-WGEXFakeBackend"]
        app.launch()
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 10))
    }
}
