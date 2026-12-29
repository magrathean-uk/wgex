// SPDX-License-Identifier: MIT

import XCTest

/// Flow tests on the fake backend, each on its own fresh container (run by `just smoke ios` with the launch smoke). They
/// guard behaviour a person depends on: the one-time kill-switch question, what an export asks before it reads keys, the
/// exclusions editor, the Help rows and what a relaunch keeps. No Network Extension or network is touched.
public final nonisolated class WGEXiOSFlowTests: XCTestCase {
    // MARK: a. First tunnel

    /// The first tunnel is asked once; On needs the warning read first and is in force once the tunnel has connected; the answer
    /// and the kill switch survive a relaunch.
    @MainActor
    public func testKillSwitchOfferOnShowsTheWarningFirstAndIsNotAskedAgain() {
        let flow = FlowApp(extra: ["-WGEXFakeHandshake"])
        defer { flow.finish() }
        flow.launchFresh()
        XCTAssertFalse(flow.app.buttons["wgex.firstTunnel.killSwitch.done"].exists, "no tunnel, no question")

        flow.reviewFixture(named: "Home", firstTunnel: true)
        flow.confirmReview()
        flow.answerKillSwitchOffer(on: true)
        let blocks = openProtection(flow)
        XCTAssertTrue(flow.waitForValue(of: blocks, "0"), "nothing is blocked before the tunnel has connected")
        flow.openTunnelPage("Home")
        flow.setOpenTunnel(on: true)
        openProtection(flow)
        XCTAssertTrue(flow.waitForValue(of: blocks, "1", timeout: 60), "the kill switch is on after the first connection")
        let pending = flow.app.staticTexts["wgex.protection.forceAllPending"]
        XCTAssertTrue(flow.waitForGone(pending, timeout: 60), "the tunnel was restarted, so the kill switch is in force")

        flow.relaunch()
        XCTAssertTrue(flow.row(named: "Home").waitForExistence(timeout: 30), "the tunnel is back after the relaunch")
        XCTAssertFalse(
            flow.app.buttons["wgex.firstTunnel.killSwitch.done"].waitForExistence(timeout: 2),
            "an answered question is not asked again after a relaunch",
        )
        openProtection(flow)
        XCTAssertTrue(flow.waitForValue(of: blocks, "1"), "the kill switch is still on after a relaunch")
    }

    /// Opens the Protection page and returns its Force all traffic switch, which the kill switch turns on.
    @MainActor @discardableResult
    private func openProtection(_ flow: FlowApp) -> XCUIElement {
        let forceAll = flow.app.switches["wgex.protection.forceAllTraffic"]
        flow.openSettings("Protection")
        XCTAssertTrue(forceAll.waitForExistence(timeout: 20))
        return forceAll
    }

    /// Off is an answer too: emptying the list and adding another tunnel does not bring the question back.
    @MainActor
    public func testKillSwitchOfferOffIsNotAskedAgain() {
        let flow = FlowApp()
        defer { flow.finish() }
        flow.launchSeeded() // the stored tunnel is the first one, offered the kill switch and answered Off
        flow.openTunnelPage("Imported tunnel")
        flow.deleteOpenTunnel()
        flow.showList()
        XCTAssertEqual(flow.rows.count, 0, "the list is empty again")

        flow.reviewFixture(named: "Office", firstTunnel: true)
        flow.confirmReview()
        flow.showList()
        XCTAssertTrue(flow.row(named: "Office").waitForExistence(timeout: 30), "Office is added to the emptied list")
        XCTAssertFalse(
            flow.app.buttons["wgex.firstTunnel.killSwitch.done"].waitForExistence(timeout: 2),
            "a person who answered Off is not asked again for the next first tunnel",
        )
    }

    // MARK: b. Tunnel page export

    /// Share without keys needs no question; each export with keys asks first and prepares nothing until confirmed.
    @MainActor
    public func testTunnelExportAsksBeforeKeysAndOpensTheQRSheet() {
        let flow = FlowApp()
        defer { flow.finish() }
        flow.launchSeeded()
        flow.openTunnelPage("Imported tunnel")
        let app = flow.app

        // Share without keys needs no question about keys: it prepares nothing and asks nothing. (The system share sheet is
        // not visible to UI tests in the simulator, so what opens is not asserted.)
        let share = app.buttons["wgex.tunnel.exportShare"]
        flow.scrollTo(share)
        share.tap()
        XCTAssertFalse(app.sheets["Show the QR code with keys?"].exists)
        XCTAssertFalse(app.sheets["Save this tunnel with its keys?"].waitForExistence(timeout: 1), "sharing without keys asks nothing")
        XCTAssertFalse(app.otherElements["wgex.export.outcome"].exists)
        XCTAssertFalse(app.staticTexts["wgex.tunnel.exportFailed"].exists, "the keyless share does not fail")
        XCTAssertTrue(app.buttons["wgex.tunnel.exportFile"].exists, "the page is still usable")

        // The file with keys asks first; declining prepares nothing.
        let file = app.buttons["wgex.tunnel.exportFile"]
        flow.scrollTo(file)
        file.tap()
        let fileQuestion = app.sheets["Save this tunnel with its keys?"]
        XCTAssertTrue(fileQuestion.waitForExistence(timeout: 20), "the file with keys asks first")
        XCTAssertTrue(app.buttons["Save with Keys"].exists)
        XCTAssertFalse(app.buttons["wgex.export.done"].exists)
        flow.decline(fileQuestion)
        XCTAssertFalse(app.buttons["wgex.export.done"].exists)
        XCTAssertFalse(app.otherElements["wgex.export.outcome"].exists, "declining leaves no result behind")

        // The QR code asks first, then opens on its own sheet and closes with Done.
        let qr = app.buttons["wgex.tunnel.exportQR"]
        flow.scrollTo(qr)
        qr.tap()
        let qrQuestion = app.sheets["Show the QR code with keys?"]
        XCTAssertTrue(qrQuestion.waitForExistence(timeout: 20), "the QR code with keys asks first")
        XCTAssertFalse(app.buttons["wgex.export.done"].exists, "nothing is shown before the answer")
        flow.decline(qrQuestion)
        XCTAssertFalse(app.buttons["wgex.export.done"].exists)

        qr.tap()
        XCTAssertTrue(qrQuestion.waitForExistence(timeout: 20))
        app.buttons["Show QR Code"].tap()
        let done = app.buttons["wgex.export.done"]
        XCTAssertTrue(done.waitForExistence(timeout: 30), "the QR sheet opens after the confirmation")
        // The bitmap itself: the no-room and failure views show a symbol under another identifier or none.
        let code = app.images["wgex.export.qrImage"]
        XCTAssertTrue(code.waitForExistence(timeout: 20), "the QR code is drawn")
        done.tap()
        XCTAssertTrue(flow.waitForGone(done), "Done closes the QR sheet")
        XCTAssertTrue(flow.waitForGone(code), "the QR code goes with its sheet")
        XCTAssertTrue(app.switches["wgex.tunnel.switch"].exists, "the tunnel page is still there")
    }

    // MARK: c. Editor exclusions

    /// An address and a port are added, a bad entry is refused in place, and what is saved is what comes back.
    @MainActor
    public func testEditorExclusionsAddRemoveValidateAndSave() {
        let flow = FlowApp()
        defer { flow.finish() }
        flow.launchSeeded()
        flow.openTunnelPage("Imported tunnel")
        let app = flow.app

        openEditorAtExclusions(flow)
        add("203.0.113.7", in: flow)
        add("8080", in: flow)
        XCTAssertEqual(entries(in: flow).count, 2, "the address and the port are listed")
        XCTAssertTrue(entry("203.0.113.7", in: flow).exists)
        XCTAssertTrue(entry("8080", in: flow).exists)

        // An entry that is not an address, range, name or port is refused in place and cannot be added.
        let input = app.textFields["wgex.editor.exclusionInput"]
        input.tap()
        input.typeText("not a host!")
        let problem = app.staticTexts["wgex.editor.exclusionProblem"]
        XCTAssertTrue(problem.waitForExistence(timeout: 20), "the bad entry shows its message in place")
        XCTAssertTrue(problem.label.contains("exclusion host name is invalid"), "the message names the problem: \(problem.label)")
        XCTAssertFalse(app.buttons["wgex.editor.addExclusion"].isEnabled, "Add is off for a bad entry")
        // An address that is already listed is refused too, rather than listed twice.
        flow.replaceText(of: input, with: "203.0.113.7")
        XCTAssertTrue(
            XCTWaiter.wait(
                for: [XCTNSPredicateExpectation(
                    predicate: NSPredicate(format: "label == %@", "This exclusion is already in the list."), object: problem,
                )], timeout: 20,
            ) == .completed,
            "an address already listed is refused, not listed twice: \(problem.label)",
        )
        flow.replaceText(of: input, with: "")
        XCTAssertTrue(flow.waitForGone(problem), "the message goes when the field is cleared")
        XCTAssertEqual(entries(in: flow).count, 2, "refused entries were not added")

        save(flow)
        XCTAssertTrue(pageRow("Exclusions, 2 exclusions", in: flow).waitForExistence(timeout: 20), "the page counts both saved entries")
        openEditorAtExclusions(flow)
        XCTAssertTrue(entry("203.0.113.7", in: flow).exists, "the address survives a save")
        XCTAssertTrue(entry("8080", in: flow).exists, "the port survives a save")

        // Remove the address and save: only the port is left on the page.
        let remove = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'wgex.editor.removeExclusion.203.0.113.7'")).firstMatch
        flow.scrollTo(remove)
        remove.tap()
        XCTAssertTrue(flow.waitForGone(entry("203.0.113.7", in: flow)), "Remove takes the address off the list")
        XCTAssertTrue(entry("8080", in: flow).exists, "removing one leaves the other")
        save(flow)
        XCTAssertTrue(pageRow("Exclusions, 1 exclusion", in: flow).waitForExistence(timeout: 20), "the removal was saved")
    }

    @MainActor
    private func pageRow(_ label: String, in flow: FlowApp) -> XCUIElement {
        flow.app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", label)).firstMatch
    }

    // MARK: d. Help

    /// The Help rows are on About: Report a Problem is a link that leaves for the browser; Export Diagnostics is a share row.
    @MainActor
    public func testHelpRowsReportAProblemAndExportDiagnostics() {
        let flow = FlowApp()
        defer { flow.finish() }
        flow.launchSeeded()
        let app = flow.app
        flow.openSettings("About")

        let report = app.links["wgex.about.reportProblem"]
        let export = app.buttons["wgex.about.exportDiagnostics"]
        flow.scrollTo(report)
        XCTAssertEqual(report.label, "Report a problem")
        XCTAssertTrue(export.exists && export.isEnabled, "Export diagnostics is there and can be used")

        // A link row hands its address to the system: the app leaves the foreground for the browser.
        report.tap()
        XCTAssertTrue(app.wait(for: .runningBackground, timeout: 20), "Report a problem leaves the app for the browser")
        app.activate()
        XCTAssertTrue(report.waitForExistence(timeout: 30), "the app comes back on About")

        // Export diagnostics opens the system share sheet (not visible to UI tests); the page stands afterwards.
        flow.scrollTo(export)
        export.tap()
        XCTAssertTrue(export.exists)
    }

    // MARK: e. Relaunch

    /// Two tunnels are added and one is deleted: after a relaunch exactly the remaining one is listed.
    @MainActor
    public func testRelaunchListsExactlyTheTunnelsThatRemain() {
        let flow = FlowApp()
        defer { flow.finish() }
        flow.launchFresh()
        flow.addTunnel(named: "Home", firstTunnel: true)
        flow.addTunnel(named: "Office")
        XCTAssertEqual(flow.rows.count, 2)

        flow.openTunnelPage("Home")
        flow.deleteOpenTunnel()
        flow.showList()
        XCTAssertTrue(flow.waitForGone(flow.row(named: "Home")), "Home leaves the list at once")

        flow.relaunch()
        XCTAssertTrue(flow.row(named: "Office").waitForExistence(timeout: 30), "Office is listed after the relaunch")
        XCTAssertEqual(flow.rows.count, 1, "exactly one tunnel is listed")
        XCTAssertFalse(flow.row(named: "Home").exists, "the deleted tunnel does not come back")
    }

    // MARK: Editor helpers

    @MainActor
    private func openEditorAtExclusions(_ flow: FlowApp) {
        let edit = flow.app.buttons["wgex.tunnel.edit"]
        XCTAssertTrue(edit.waitForExistence(timeout: 20))
        edit.tap()
        let input = flow.app.textFields["wgex.editor.exclusionInput"]
        flow.scrollTo(input, attempts: 14)
    }

    @MainActor
    private func add(_ text: String, in flow: FlowApp) {
        let input = flow.app.textFields["wgex.editor.exclusionInput"]
        flow.scrollTo(input)
        input.tap()
        input.typeText(text)
        let add = flow.app.buttons["wgex.editor.addExclusion"]
        XCTAssertTrue(flow.waitForEnabled(add), "Add is on for \(text)")
        add.tap()
        XCTAssertTrue(entry(text, in: flow).waitForExistence(timeout: 20), "\(text) is listed")
        XCTAssertTrue(["", "Address, range or host name"].contains(input.value as? String ?? ""), "the field is empty after Add")
    }

    @MainActor
    private func entry(_ text: String, in flow: FlowApp) -> XCUIElement {
        flow.app.staticTexts.matching(NSPredicate(format: "identifier BEGINSWITH %@", "wgex.editor.exclusion.\(text)")).firstMatch
    }

    @MainActor
    private func entries(in flow: FlowApp) -> XCUIElementQuery {
        flow.app.staticTexts.matching(NSPredicate(format: "identifier BEGINSWITH 'wgex.editor.exclusion.'"))
    }

    /// Saves the open editor and waits for it to close.
    @MainActor
    private func save(_ flow: FlowApp) {
        let save = flow.app.buttons["wgex.editor.save"]
        XCTAssertTrue(save.waitForExistence(timeout: 20))
        save.tap()
        XCTAssertTrue(flow.waitForGone(save, timeout: 30), "the editor closes after Save")
        XCTAssertTrue(flow.app.switches["wgex.tunnel.switch"].waitForExistence(timeout: 20))
    }
}
