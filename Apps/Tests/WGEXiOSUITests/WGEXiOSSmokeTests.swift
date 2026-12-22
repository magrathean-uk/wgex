// SPDX-License-Identifier: MIT

import XCTest

/// Launch and navigation smoke: a fresh launch, onboarding, one generated tunnel, its page, the editor, the archive export
/// prompt, the About links, and a relaunch that must still list the tunnel. It asserts that nothing crashes and the
/// expected elements exist. The flows live in `WGEXiOSFlowTests`. Run with `just smoke ios`. The fake backend and the
/// generated fixture are used; no Network Extension or network is touched.
public final nonisolated class WGEXiOSSmokeTests: XCTestCase {
    @MainActor
    public func testLaunchImportNavigateAndRelaunch() {
        let flow = FlowApp()
        defer { flow.finish() }
        let app = flow.app

        flow.launchFresh()
        XCTAssertEqual(flow.rows.count, 0, "a fresh launch starts with no tunnels")

        flow.addTunnel(named: "Home", firstTunnel: true)
        openPageAndEditor(flow)
        askAndDeclineExport(flow)
        openPrivacyPolicy(flow)

        // Relaunch on the same container: onboarding stays done and the tunnel is still listed.
        flow.relaunch()
        XCTAssertTrue(flow.row(named: "Home").waitForExistence(timeout: 30), "the tunnel survives a relaunch")
        XCTAssertFalse(app.buttons["Continue"].exists)
    }

    /// Tunnel listed; open its page, then the editor and cancel it without changes.
    @MainActor
    private func openPageAndEditor(_ flow: FlowApp) {
        let app = flow.app
        flow.openTunnelPage("Home")
        XCTAssertTrue(app.buttons["wgex.tunnel.delete"].exists)
        let edit = app.buttons["wgex.tunnel.edit"]
        XCTAssertTrue(edit.waitForExistence(timeout: 20))
        edit.tap()
        let cancel = app.buttons["wgex.editor.cancelChanges"]
        XCTAssertTrue(cancel.waitForExistence(timeout: 20))
        XCTAssertTrue(app.buttons["wgex.editor.save"].exists)
        cancel.tap()
        XCTAssertTrue(flow.waitForGone(cancel), "the editor closes on Cancel")
        XCTAssertTrue(app.switches["wgex.tunnel.switch"].exists)
    }

    /// Export: iPhone and iPad export every tunnel as an archive from General; ask, then decline.
    @MainActor
    private func askAndDeclineExport(_ flow: FlowApp) {
        let app = flow.app
        flow.showList()
        flow.openSettings("General")
        let export = app.buttons["wgex.general.exportArchive"]
        flow.scrollTo(export)
        export.tap()
        let dialog = app.sheets["Export every tunnel with its keys?"]
        XCTAssertTrue(dialog.waitForExistence(timeout: 20))
        XCTAssertTrue(app.buttons["Prepare Archive with Keys"].exists)
        flow.decline(dialog)
        XCTAssertTrue(export.exists)
    }

    /// About lists the Privacy Policy row beside the other links; it hands its page to the browser, so the app leaves the
    /// foreground, and it is back on About afterwards.
    @MainActor
    private func openPrivacyPolicy(_ flow: FlowApp) {
        let app = flow.app
        flow.showList()
        flow.openSettings("About")
        let privacy = app.links["wgex.about.privacyPolicy"]
        flow.scrollTo(privacy)
        XCTAssertEqual(privacy.label, "Privacy Policy")
        privacy.tap()
        XCTAssertTrue(app.wait(for: .runningBackground, timeout: 45), "the Privacy Policy row opens the browser")
        app.activate()
        XCTAssertTrue(app.links["wgex.about.privacyPolicy"].waitForExistence(timeout: 30), "the app comes back on About")
    }
}
