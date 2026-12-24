// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

import XCTest

/// One app under test on the fake backend with its own fresh container, shared by the flow tests and the screenshots run.
/// Everything waits for the element it needs; nothing sleeps. A launch on the same container keeps tunnels and answers.
@MainActor
internal final class FlowApp {
    internal let app = XCUIApplication()
    internal let container: URL

    /// `extra` are further launch arguments, such as `-WGEXFakeScenario protected` or `-WGEXAppearance dark`.
    internal init(extra: [String] = []) {
        container = FileManager.default.temporaryDirectory
            .appendingPathComponent("WGEX-flow-\(UUID().uuidString)", isDirectory: true)
        app.launchArguments = ["-WGEXFakeBackend", "-WGEXFakeContainer", container.path] + extra
    }

    /// Ends the app and removes the container.
    internal func finish() {
        app.terminate()
        try? FileManager.default.removeItem(at: container)
    }

    // MARK: Launch

    /// A fresh launch through onboarding to the tunnel list.
    internal func launchFresh() {
        app.launch()
        XCTAssertTrue(app.staticTexts["Your connection. Your server."].waitForExistence(timeout: 45), "onboarding is the first screen")
        passOnboarding()
        showList()
        XCTAssertTrue(app.buttons["wgex.addProfile"].waitForExistence(timeout: 20))
    }

    /// A launch whose fake scenario stores one tunnel, "Imported tunnel", and finishes onboarding; it skips the onboarding walk
    /// and the first import for tests about something else. The first tunnel's kill-switch offer is answered Off.
    internal func launchSeeded() {
        app.launchArguments += ["-WGEXFakeScenario", "unprotected"]
        app.launch()
        answerKillSwitchOffer(on: false)
        showList()
        XCTAssertTrue(row(named: "Imported tunnel").waitForExistence(timeout: 45))
    }

    /// Stops the app and starts it again on the same container; onboarding is done, so the list comes first.
    internal func relaunch() {
        app.terminate()
        app.launch()
        showList()
        XCTAssertTrue(app.buttons["wgex.addProfile"].waitForExistence(timeout: 45), "the list shows after a relaunch")
    }

    /// Steps forward with Continue to the import step; Skip there ends the setup, since nothing was brought in.
    internal func passOnboarding() {
        let skip = app.buttons["Skip"]
        let next = app.buttons["Continue"]
        for _ in 0 ..< 5 where !skip.exists {
            if next.waitForExistence(timeout: 20) { next.tap() }
        }
        XCTAssertTrue(skip.waitForExistence(timeout: 20))
        skip.tap()
        XCTAssertTrue(waitForGone(skip), "Skip closes the setup")
    }

    /// iPhone starts on the list and pages push onto it; on iPad the list is the sidebar, shown if it is collapsed.
    internal func showList() {
        let add = app.buttons["wgex.addProfile"]
        for _ in 0 ..< 5 {
            if add.exists { return }
            let back = app.navigationBars.buttons.element(boundBy: 0)
            if app.buttons["Show Sidebar"].exists {
                app.buttons["Show Sidebar"].tap()
            } else if back.exists {
                back.tap()
            }
            if add.waitForExistence(timeout: 2) { return }
        }
    }

    /// Opens a settings page (General, Protection, Log, About) from the list.
    internal func openSettings(_ name: String) {
        showList()
        let entry = app.buttons[name].firstMatch
        XCTAssertTrue(entry.waitForExistence(timeout: 20), "\(name) is on the list")
        entry.tap()
    }

    // MARK: Tunnels

    /// Every tunnel row on the list.
    internal var rows: XCUIElementQuery {
        app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'wgex.tunnel.row.'"))
    }

    internal func row(named name: String) -> XCUIElement {
        rows.matching(NSPredicate(format: "label CONTAINS %@", name)).firstMatch
    }

    /// Loads the generated fixture (random keys) through the debug page into the Add a Tunnel review, named `name`. The
    /// review is left open. The first tunnel explains the VPN permission prompt first.
    internal func reviewFixture(named name: String, firstTunnel: Bool) {
        showList()
        openSettings("General")
        app.buttons["Debug"].tap()
        app.buttons["Load fixture"].tap()
        if firstTunnel {
            let notice = app.buttons["wgex.installNotice.continue"]
            XCTAssertTrue(notice.waitForExistence(timeout: 30), "the first tunnel explains the VPN permission first")
            notice.tap()
        }
        let field = app.textFields["wgex.importReview.name"]
        XCTAssertTrue(field.waitForExistence(timeout: 30))
        replaceText(of: field, with: name)
    }

    /// Adds the reviewed fixture. The first tunnel then gets the one-time kill-switch offer, left to the caller.
    internal func confirmReview() {
        let add = app.buttons["Add"]
        XCTAssertTrue(add.waitForExistence(timeout: 30))
        XCTAssertTrue(add.isEnabled)
        add.tap()
    }

    /// Adds one fixture tunnel under `name`. The first one is offered the kill switch; it is answered Off here.
    internal func addTunnel(named name: String, firstTunnel: Bool = false) {
        reviewFixture(named: name, firstTunnel: firstTunnel)
        confirmReview()
        if firstTunnel { answerKillSwitchOffer(on: false) }
        showList()
        XCTAssertTrue(row(named: name).waitForExistence(timeout: 30), "\(name) is listed")
    }

    internal func answerKillSwitchOffer(on: Bool) {
        let done = app.buttons["wgex.firstTunnel.killSwitch.done"]
        XCTAssertTrue(done.waitForExistence(timeout: 30), "the first tunnel is offered the kill switch")
        if on { turnOnKillSwitchInOffer() }
        done.tap()
        XCTAssertTrue(waitForGone(done), "answering closes the offer")
    }

    /// Turns the offer's switch on through the warning, which only unlocks once its end has been read.
    internal func turnOnKillSwitchInOffer() {
        turnOnKillSwitch(app.switches["wgex.migration.killSwitch"])
    }

    /// Turns a Kill switch on through its warning, which only unlocks once its end has been read.
    internal func turnOnKillSwitch(_ toggle: XCUIElement) {
        XCTAssertTrue(toggle.waitForExistence(timeout: 20))
        toggle.tap()
        let confirm = app.buttons["Turn on"]
        XCTAssertTrue(confirm.waitForExistence(timeout: 20), "the warning comes before the switch turns on")
        XCTAssertEqual(toggle.value as? String, "0", "the switch stays off until the warning is confirmed")
        // Where the text is longer than the screen, Turn on stays off until its end has been read.
        for _ in 0 ..< 6 where !confirm.isEnabled {
            app.swipeUp()
        }
        XCTAssertTrue(waitForEnabled(confirm), "the warning unlocks once its end is visible")
        confirm.tap()
        XCTAssertTrue(waitForValue(of: toggle, "1"), "confirming turns the switch on")
    }

    internal func openTunnelPage(_ name: String) {
        showList()
        let row = row(named: name)
        XCTAssertTrue(row.waitForExistence(timeout: 30), "\(name) is listed")
        row.tap()
        XCTAssertTrue(app.switches["wgex.tunnel.switch"].waitForExistence(timeout: 20), "the tunnel page opens")
    }

    /// Turns the tunnel whose page is open on or off with its switch.
    internal func setOpenTunnel(on: Bool) {
        let toggle = app.switches["wgex.tunnel.switch"]
        XCTAssertTrue(waitForEnabled(toggle))
        toggle.tap()
        XCTAssertTrue(waitForValue(of: toggle, on ? "1" : "0"), "the switch turns the tunnel \(on ? "on" : "off")")
    }

    /// Deletes the tunnel whose page is open, through its confirmation.
    internal func deleteOpenTunnel() {
        let delete = app.buttons["wgex.tunnel.delete"]
        scrollTo(delete)
        delete.tap()
        let confirm = app.alerts.buttons["Delete"]
        XCTAssertTrue(confirm.waitForExistence(timeout: 20), "deleting asks first")
        confirm.tap()
        XCTAssertTrue(waitForGone(app.switches["wgex.tunnel.switch"]), "the page closes after the delete")
    }

    // MARK: Waiting and acting

    /// Deletes what the field holds and types `text` in its place.
    internal func replaceText(of field: XCUIElement, with text: String) {
        field.tap()
        let placeholder = field.placeholderValue ?? ""
        for _ in 0 ..< 3 {
            let current = (field.value as? String) ?? ""
            if current.isEmpty || current == placeholder { break }
            field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: current.count))
        }
        if !text.isEmpty { field.typeText(text) }
    }

    /// Scrolls the page up until the element can be tapped (a lazy list creates it only when it is near).
    internal func scrollTo(_ element: XCUIElement, attempts: Int = 24) {
        _ = element.waitForExistence(timeout: 3)
        // Full swipes bring a lazily created row near; short drags then settle it clear of the bars and the edge.
        for _ in 0 ..< attempts where !element.exists {
            app.swipeUp()
        }
        let from = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.65))
        let to = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.45))
        for _ in 0 ..< 6 where !(element.exists && element.isHittable) {
            from.press(forDuration: 0.05, thenDragTo: to)
        }
        XCTAssertTrue(element.exists && element.isHittable, "\(element) can be reached")
    }

    /// Declines a confirmation: Cancel on a phone's action sheet, the dismiss region on a popover.
    internal func decline(_ dialog: XCUIElement) {
        let cancel = app.buttons["Cancel"]
        if cancel.exists {
            cancel.tap()
        } else {
            app.otherElements["PopoverDismissRegion"].tap()
        }
        XCTAssertTrue(waitForGone(dialog), "declining closes the question")
    }

    internal func waitForGone(_ element: XCUIElement, timeout: TimeInterval = 20) -> Bool {
        wait(NSPredicate(format: "exists == false"), element, timeout)
    }

    internal func waitForEnabled(_ element: XCUIElement, timeout: TimeInterval = 20) -> Bool {
        wait(NSPredicate(format: "isEnabled == true"), element, timeout)
    }

    internal func waitForValue(of element: XCUIElement, _ value: String, timeout: TimeInterval = 20) -> Bool {
        wait(NSPredicate(format: "value == %@", value), element, timeout)
    }

    private func wait(_ predicate: NSPredicate, _ element: XCUIElement, _ timeout: TimeInterval) -> Bool {
        XCTWaiter.wait(for: [XCTNSPredicateExpectation(predicate: predicate, object: element)], timeout: timeout) == .completed
    }
}
