// SPDX-License-Identifier: MIT

import XCTest

/// Launch and navigation smoke: a fresh launch, onboarding, one generated tunnel, its page, the editor, the archive export
/// prompt, and a relaunch that must still list the tunnel. It asserts that nothing crashes and the expected elements exist.
/// Run with `just smoke ios`. The fake backend and the generated fixture are used; no Network Extension or network is touched.
public final nonisolated class WGEXiOSSmokeTests: XCTestCase {
    @MainActor
    public func testLaunchImportNavigateAndRelaunch() {
        let container = FileManager.default.temporaryDirectory
            .appendingPathComponent("WGEX-smoke-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: container) }
        let app = XCUIApplication()
        app.launchArguments = ["-WGEXFakeBackend", "-WGEXFakeContainer", container.path]

        // Fresh launch and onboarding.
        app.launch()
        defer { app.terminate() }
        XCTAssertTrue(app.staticTexts["Your connection. Your server."].waitForExistence(timeout: 15))
        passOnboarding(in: app)
        showList(in: app)
        XCTAssertTrue(app.buttons["wgex.addProfile"].waitForExistence(timeout: 5))
        XCTAssertFalse(row(in: app).exists, "a fresh launch starts with no tunnels")

        importFixture(in: app)
        openPageAndEditor(in: app)
        askAndDeclineExport(in: app)

        // Relaunch on the same container: onboarding stays done and the tunnel is still listed.
        app.terminate()
        app.launch()
        showList(in: app)
        XCTAssertTrue(app.buttons["wgex.addProfile"].waitForExistence(timeout: 15))
        XCTAssertTrue(row(in: app).waitForExistence(timeout: 10), "the tunnel survives a relaunch")
        XCTAssertFalse(app.buttons["Continue"].exists)
    }

    /// Import the generated fixture (random keys) through the debug harness.
    @MainActor
    private func importFixture(in app: XCUIApplication) {
        app.staticTexts["General"].tap()
        app.buttons["Debug"].tap()
        app.buttons["Load fixture"].tap()
        // The fixture opens the Add a Tunnel review; the first saved tunnel explains the VPN permission prompt first.
        let notice = app.buttons["wgex.installNotice.continue"]
        if notice.waitForExistence(timeout: 5) { notice.tap() }
        let add = app.buttons["Add"]
        XCTAssertTrue(add.waitForExistence(timeout: 10))
        XCTAssertTrue(add.isEnabled)
        add.tap()
        // The first tunnel added outside the migration is offered the kill switch once; leave it off.
        let offerDone = app.buttons["wgex.firstTunnel.killSwitch.done"]
        if offerDone.waitForExistence(timeout: 8) { offerDone.tap() }
    }

    /// Tunnel listed; open its page.
    @MainActor
    private func openPageAndEditor(in app: XCUIApplication) {
        showList(in: app)
        XCTAssertTrue(row(in: app).waitForExistence(timeout: 10))
        row(in: app).tap()
        XCTAssertTrue(app.switches["wgex.tunnel.switch"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["wgex.tunnel.delete"].exists)

        // Editor opens and cancels without changes.
        let edit = app.buttons["wgex.tunnel.edit"]
        XCTAssertTrue(edit.waitForExistence(timeout: 5))
        edit.tap()
        let cancel = app.buttons["wgex.editor.cancelChanges"]
        XCTAssertTrue(cancel.waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["wgex.editor.save"].exists)
        cancel.tap()
        XCTAssertTrue(waitForGone(cancel), "the editor closes on Cancel")
        XCTAssertTrue(app.switches["wgex.tunnel.switch"].exists)
    }

    /// Export: iPhone and iPad export every tunnel as an archive from General; ask, then decline.
    @MainActor
    private func askAndDeclineExport(in app: XCUIApplication) {
        showList(in: app)
        app.staticTexts["General"].tap()
        let export = app.buttons["wgex.general.exportArchive"]
        if !export.isHittable { app.swipeUp() }
        XCTAssertTrue(export.waitForExistence(timeout: 5))
        export.tap()
        // The question is an action sheet on a phone and a popover elsewhere; the popover has no Cancel button.
        let dialog = app.sheets["Export every tunnel with its keys?"]
        XCTAssertTrue(dialog.waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["Prepare Archive with Keys"].exists)
        let decline = app.buttons["Cancel"]
        if decline.exists {
            decline.tap()
        } else {
            app.otherElements["PopoverDismissRegion"].tap()
        }
        XCTAssertTrue(waitForGone(dialog), "declining the export closes the question")
        XCTAssertTrue(export.exists)
    }

    @MainActor
    private func row(in app: XCUIApplication) -> XCUIElement {
        app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'wgex.tunnel.row.'")).firstMatch
    }

    @MainActor
    private func waitForGone(_ element: XCUIElement, timeout: TimeInterval = 5) -> Bool {
        XCTWaiter.wait(
            for: [XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"), object: element)], timeout: timeout,
        ) == .completed
    }

    /// Steps forward with Continue, or Skip on the optional import step, until Finish setup is offered; each step is waited for.
    @MainActor
    private func passOnboarding(in app: XCUIApplication) {
        let finish = app.buttons["Finish setup"]
        let step = app.buttons.matching(NSPredicate(format: "label IN {'Continue', 'Skip'}")).firstMatch
        for _ in 0 ..< 10 where !finish.exists {
            if step.waitForExistence(timeout: 5) { step.tap() }
        }
        XCTAssertTrue(finish.waitForExistence(timeout: 5))
        finish.tap()
    }

    /// iPhone starts on the list and pages push onto it; on iPad the list is the sidebar, shown if it is collapsed.
    @MainActor
    private func showList(in app: XCUIApplication) {
        for _ in 0 ..< 4 {
            if app.buttons["wgex.addProfile"].waitForExistence(timeout: 2) { return }
            let back = app.navigationBars.buttons.element(boundBy: 0)
            if app.buttons["Show Sidebar"].exists {
                app.buttons["Show Sidebar"].tap()
            } else if back.exists {
                back.tap()
            }
        }
    }
}
