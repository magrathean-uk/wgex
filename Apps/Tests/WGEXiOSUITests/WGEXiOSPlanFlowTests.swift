// SPDX-License-Identifier: MIT

import XCTest

/// Flow tests for the gaps against the product plan on the fake backend (run by `just smoke ios` with the other flows): one
/// control called Kill switch, Pause for Sign-In, the exclusions that say what this platform does, and the first screen.
public final nonisolated class WGEXiOSPlanFlowTests: XCTestCase {
    // MARK: One Kill switch, and Pause for Sign-In

    /// The Protection page has one control, called Kill switch: on through its warning, and off again by the same switch.
    @MainActor
    public func testKillSwitchIsOneControlOnTheProtectionPageAndTurnsOffAgain() {
        let flow = FlowApp()
        defer { flow.finish() }
        flow.launchSeeded()
        flow.openSettings("Protection")
        let app = flow.app
        let toggle = app.switches["wgex.protection.killSwitch"]
        XCTAssertTrue(toggle.waitForExistence(timeout: 20))
        XCTAssertEqual(toggle.label, "Kill switch")
        XCTAssertFalse(app.switches["wgex.protection.forceAllTraffic"].exists, "there is no second switch under another name")

        flow.turnOnKillSwitch(toggle)
        saveProtection(flow)
        XCTAssertEqual(toggle.value as? String, "1", "the saved kill switch is on")
        toggle.tap()
        XCTAssertTrue(flow.waitForValue(of: toggle, "0"), "the same switch turns it off, with no warning")
        saveProtection(flow)
        XCTAssertEqual(toggle.value as? String, "0", "the saved kill switch is off again")
    }

    /// With the kill switch on and the tunnel up, Pause for Sign-In asks with the Mac's warning, counts down, and End Now
    /// puts it back.
    @MainActor
    public func testPauseForSignInWarnsAndEndsNow() {
        let flow = FlowApp(extra: ["-WGEXFakeScenario", "protected"])
        defer { flow.finish() }
        flow.launchSeeded()
        let app = flow.app
        flow.openTunnelPage("Imported profile")
        XCTAssertFalse(app.buttons["wgex.tunnel.signInPause"].exists, "no kill switch, nothing to pause")

        flow.openSettings("Protection")
        flow.turnOnKillSwitch(app.switches["wgex.protection.killSwitch"])
        saveProtection(flow)
        flow.openTunnelPage("Imported profile")

        let pause = app.buttons["wgex.tunnel.signInPause"]
        XCTAssertTrue(pause.waitForExistence(timeout: 20), "the kill switch is on and the tunnel is up")
        pause.tap()
        let question = app.sheets["Pause for Sign-In"]
        XCTAssertTrue(question.waitForExistence(timeout: 20), "the pause asks first")
        XCTAssertTrue(
            question.staticTexts
                .matching(
                    NSPredicate(format: "label CONTAINS 'Your traffic is not protected until the window ends. Use it only to sign in.'"),
                )
                .firstMatch.exists,
            "the warning is the Mac's sentence",
        )
        flow.decline(question)
        XCTAssertFalse(app.buttons["wgex.tunnel.signInPause.end"].exists, "declining opens nothing")

        pause.tap()
        XCTAssertTrue(question.waitForExistence(timeout: 20))
        question.buttons["Pause for Sign-In"].firstMatch.tap()
        let end = app.buttons["wgex.tunnel.signInPause.end"]
        XCTAssertTrue(end.waitForExistence(timeout: 20), "the window is open with End Now")
        XCTAssertEqual(end.label, "End Now")
        XCTAssertTrue(app.staticTexts["wgex.tunnel.signInPause.countdown"].exists, "the countdown shows")

        XCTAssertTrue(flow.waitForEnabled(end, timeout: 15))
        end.tap()
        XCTAssertTrue(flow.waitForGone(end, timeout: 15), "End Now closes the window")
        XCTAssertTrue(
            app.buttons["wgex.tunnel.signInPause"].waitForExistence(timeout: 20),
            "the kill switch is back, so the pause is offered again",
        )
    }

    // MARK: First screen

    /// The welcome step shows its heading once; its navigation title is the compact one, not a second large heading.
    @MainActor
    public func testWelcomeShowsItsHeadingOnce() {
        let flow = FlowApp()
        defer { flow.finish() }
        flow.app.launch()
        let heading = flow.app.staticTexts.matching(NSPredicate(format: "label == 'Your connection. Your server.'"))
        XCTAssertTrue(heading.firstMatch.waitForExistence(timeout: 15), "onboarding is the first screen")
        XCTAssertEqual(heading.count, 1, "the heading is not repeated")
    }

    // MARK: Exclusions

    /// The editor's caption says what iPhone and iPad do with exclusions, and a port is refused in place.
    @MainActor
    public func testEditorExclusionsCaptionAndPortRefusal() {
        let flow = FlowApp()
        defer { flow.finish() }
        flow.launchSeeded()
        flow.openTunnelPage("Imported profile")
        let app = flow.app
        let edit = app.buttons["wgex.tunnel.edit"]
        XCTAssertTrue(edit.waitForExistence(timeout: 20))
        edit.tap()
        let input = app.textFields["wgex.editor.exclusionInput"]
        flow.scrollTo(input, attempts: 14)

        // The caption says what this platform does with them.
        let note = app.staticTexts["wgex.editor.exclusionsNote"]
        flow.scrollTo(note)
        XCTAssertTrue(note.label.contains("skips the tunnel") && note.label.contains("ignored while the kill switch is on"), note.label)

        // A port is refused in place on iPhone and iPad: ports are a Mac option.
        flow.scrollTo(input)
        input.tap()
        input.typeText("8080")
        let portProblem = app.staticTexts["wgex.editor.exclusionProblem"]
        XCTAssertTrue(portProblem.waitForExistence(timeout: 20), "the port shows its refusal in place")
        XCTAssertEqual(portProblem.label, "Ports cannot be excluded on this device.")
        XCTAssertFalse(app.buttons["wgex.editor.addExclusion"].isEnabled, "Add is off for a port")
        flow.replaceText(of: input, with: "")
        XCTAssertTrue(flow.waitForGone(portProblem))
    }

    /// Saves the Protection page's change and waits for Save to go.
    @MainActor
    private func saveProtection(_ flow: FlowApp) {
        let save = flow.app.buttons["Save"]
        XCTAssertTrue(save.waitForExistence(timeout: 20), "an edit offers Save")
        save.tap()
        XCTAssertTrue(flow.waitForGone(save, timeout: 20), "Save goes once the change is saved")
    }
}
