// SPDX-License-Identifier: MIT

import XCTest

/// Plan flow tests on the fake backend (run by `just smoke ios` with `WGEXiOSPlanFlowTests`): a valid file that cannot run yet is added as
/// a tunnel to finish,
/// and the guided migration's kill switch step asks through the same warning as the first tunnel's offer.
@MainActor
public extension WGEXiOSPlanFlowTests {
    /// The fixture file, without its `Address` line when `unfinished`.
    private func configuration(unfinished: Bool) throws -> String {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0 ..< 4 {
            root.deleteLastPathComponent()
        }
        let text = try String(contentsOf: root.appendingPathComponent("Tests/Fixtures/conf/single-peer-full-tunnel.conf"), encoding: .utf8)
        return unfinished ? text.replacingOccurrences(of: "Address = 10.77.0.2/32\n", with: "") : text
    }

    /// Types `text` on the paste page and opens its review.
    private func pasteAndReview(_ flow: FlowApp, _ text: String) {
        let app = flow.app
        let field = app.textViews["wgex.pasteConfiguration"]
        XCTAssertTrue(field.waitForExistence(timeout: 20))
        field.tap()
        field.typeText(text)
        if app.buttons["wgex.pasteDone"].exists {
            app.buttons["wgex.pasteDone"].tap()
        }
        let review = app.buttons["wgex.reviewConfiguration"]
        if !review.isHittable {
            app.swipeUp()
        }
        review.tap()
    }

    /// An unfinished file is reviewed with a warning and only Add; the tunnel is listed as Needs finishing, its switch is off
    /// and disabled with the reason, it has no export, and all of it survives a relaunch.
    func testUnfinishedFileIsAddedToFinishAndNeverConnected() throws {
        let flow = FlowApp()
        defer { flow.finish() }
        flow.launchFresh()
        let app = flow.app
        app.buttons["wgex.addProfile"].tap()
        // The first tunnel explains the VPN permission before any source.
        let notice = app.buttons["wgex.installNotice.continue"]
        if notice.waitForExistence(timeout: 5) { notice.tap() }
        let paste = app.buttons["wgex.importPaste"]
        XCTAssertTrue(paste.waitForExistence(timeout: 20))
        paste.tap()
        try pasteAndReview(flow, configuration(unfinished: true))

        let add = app.buttons["Add"]
        XCTAssertTrue(add.waitForExistence(timeout: 20))
        XCTAssertTrue(add.isEnabled, "a valid file that cannot run yet can be added")
        XCTAssertFalse(app.buttons["Add and Activate"].exists, "it is never offered Add and Activate")
        XCTAssertTrue(
            app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'Needs an address'")).firstMatch.exists,
            "the review says what it needs",
        )
        add.tap()
        flow.answerKillSwitchOffer(on: false)
        flow.showList()
        let listed = app.staticTexts.matching(NSPredicate(format: "identifier BEGINSWITH 'wgex.tunnel.needsFinishing.'")).firstMatch
        XCTAssertTrue(listed.waitForExistence(timeout: 30), "the list says the tunnel needs finishing")
        XCTAssertTrue(listed.label.hasPrefix("Needs finishing. Add an address"), listed.label)

        listed.tap()
        let toggle = app.switches["wgex.tunnel.switch"]
        XCTAssertTrue(toggle.waitForExistence(timeout: 20))
        XCTAssertFalse(toggle.isEnabled, "the switch is disabled until the editor finishes the tunnel")
        XCTAssertEqual(toggle.value as? String, "0")
        XCTAssertTrue(app.staticTexts["Needs finishing"].exists, "the page says why")
        XCTAssertFalse(app.buttons["wgex.tunnel.exportFile"].exists || app.buttons["wgex.tunnel.exportQR"].exists, "no export or QR")
        XCTAssertFalse(app.buttons["wgex.tunnel.onDemand"].exists, "no connect on demand")

        flow.relaunch()
        XCTAssertTrue(
            app.staticTexts.matching(NSPredicate(format: "identifier BEGINSWITH 'wgex.tunnel.needsFinishing.'")).firstMatch
                .waitForExistence(timeout: 30),
            "the tunnel to finish is still listed after a relaunch",
        )
    }

    /// The migration's own kill switch step shows the warning when On is chosen, and the switch stays off until it is confirmed.
    func testMigrationKillSwitchStepAsksThroughTheWarningBeforeTurningOn() throws {
        let flow = FlowApp()
        defer { flow.finish() }
        let app = flow.app
        app.launch()
        XCTAssertTrue(app.staticTexts["Your connection. Your server."].waitForExistence(timeout: 45))
        app.buttons["Continue"].tap()
        app.buttons["Continue"].tap()
        let paste = app.buttons["wgex.migration.paste"]
        XCTAssertTrue(paste.waitForExistence(timeout: 20), "the Bring tunnels step")
        paste.tap()
        try pasteAndReview(flow, configuration(unfinished: false))
        let add = app.buttons["Add"]
        XCTAssertTrue(add.waitForExistence(timeout: 20))
        add.tap()
        let fromWireGuard = app.buttons["wgex.migration.originWireGuard"]
        XCTAssertTrue(fromWireGuard.waitForExistence(timeout: 30), "the sheet closes and the step asks where the tunnels came from")
        fromWireGuard.tap()
        let next = app.buttons["Continue"]
        XCTAssertTrue(next.waitForExistence(timeout: 30), "the sheet closes and the step offers Continue")
        next.tap()
        for toggle in ["wgex.migration.tunnelOff", "wgex.migration.onDemandOff"] {
            XCTAssertTrue(app.switches[toggle].waitForExistence(timeout: 20))
            app.switches[toggle].tap()
        }
        next.tap()
        flow.turnOnKillSwitch(app.switches["wgex.migration.killSwitch"])
    }
}
