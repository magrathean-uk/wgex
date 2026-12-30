// SPDX-License-Identifier: MIT

import XCTest

/// Walks the main screens with demo tunnels on the fake backend and saves one PNG per screen. Run with `just screenshots ios`,
/// which names the folder in `WGEX_SCREENSHOT_DIR` (inside the build output, never the repository) and the device in
/// `WGEX_SCREENSHOT_DEVICE`. Without both, or with an empty one, the tests skip, so no other run writes files.
///
/// The tunnels are generated fixtures under neutral names; their keys are random and never shown: the editor keeps the
/// private key hidden and the review lists the public side only. Home is switched on, which the fake backend can show.
public final nonisolated class WGEXiOSScreenshotTests: XCTestCase {
    @MainActor
    public func testScreensLight() throws {
        try walk(appearance: "light")
    }

    @MainActor
    public func testScreensDark() throws {
        try walk(appearance: "dark")
    }

    @MainActor
    private func walk(appearance: String) throws {
        let environment = ProcessInfo.processInfo.environment
        guard let directory = environment["WGEX_SCREENSHOT_DIR"], !directory.isEmpty,
              let device = environment["WGEX_SCREENSHOT_DEVICE"], !device.isEmpty
        else { throw XCTSkip("screenshots run through `just screenshots ios`") }
        let root = URL(fileURLWithPath: directory, isDirectory: true)
        let folder = root.appendingPathComponent(device, isDirectory: true).appendingPathComponent(appearance, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)

        let flow = FlowApp(extra: ["-WGEXAppearance", appearance])
        defer { flow.finish() }
        let app = flow.app
        func shoot(_ name: String) throws {
            let png = app.screenshot().pngRepresentation
            try png.write(to: folder.appendingPathComponent("\(name).png"), options: .atomic)
        }

        flow.launchFresh()
        flow.addTunnel(named: "Home", firstTunnel: true)
        flow.addTunnel(named: "Office")

        // Home is on: the list and its page show the connected state.
        flow.openTunnelPage("Home")
        let toggle = app.switches["wgex.tunnel.switch"]
        toggle.tap()
        XCTAssertTrue(flow.waitForValue(of: toggle, "1"))
        XCTAssertTrue(app.staticTexts["Active"].waitForExistence(timeout: 20), "the fake backend shows Home as active")
        flow.showList()
        XCTAssertTrue(flow.row(named: "Home").waitForExistence(timeout: 20))
        try shoot("01-tunnel-list")

        flow.openTunnelPage("Home")
        try shoot("02-tunnel-page")

        // The editor opens on the tunnel's form; the private key stays hidden in it.
        app.buttons["wgex.tunnel.edit"].tap()
        let cancel = app.buttons["wgex.editor.cancelChanges"]
        XCTAssertTrue(cancel.waitForExistence(timeout: 20))
        try shoot("03-editor-form")
        cancel.tap()
        XCTAssertTrue(flow.waitForGone(cancel))

        flow.showList()
        flow.openSettings("Protection")
        XCTAssertTrue(app.switches["wgex.protection.forceAllTraffic"].waitForExistence(timeout: 20))
        try shoot("04-protection")

        // A third tunnel under review, not added: the review is the last screen, so nothing needs closing.
        flow.reviewFixture(named: "Travel", firstTunnel: false)
        XCTAssertTrue(app.buttons["Add"].waitForExistence(timeout: 20))
        let keyboard = app.keyboards.firstMatch
        let enter = keyboard.buttons.matching(NSPredicate(format: "label ==[c] 'return'")).firstMatch
        if keyboard.exists, enter.exists { enter.tap() }
        if keyboard.exists, !flow.waitForGone(keyboard, timeout: 2) { app.staticTexts["Review Tunnel"].tap() }
        XCTAssertTrue(flow.waitForGone(app.keyboards.firstMatch), "the keyboard is put away for the picture")
        try shoot("05-import-review")
    }
}
