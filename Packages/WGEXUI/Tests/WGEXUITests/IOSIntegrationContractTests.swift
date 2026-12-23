// SPDX-License-Identifier: MIT

import Foundation
import Testing

/// iOS views compile only in the app, so the hook-ups are pinned in source (b5-ios-integration).
private struct IOSIntegrationContractTests {
    private var root: URL {
        URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    private func source(_ path: String) throws -> String {
        try String(contentsOf: root.appending(path: path), encoding: .utf8)
    }

    private let sources = "Packages/WGEXUI/Sources/WGEXUI/"
    private var screens: String { sources + "Screens/iOS/" }

    @Test func `general page delegates the archive export to the confirming section`() throws {
        let page = try source(screens + "IOSAppPages.swift")
        #expect(page.contains("IOSArchiveExportSection(model: model)"))
        for dead in ["IOSArchiveShareSheet", "exportURL", "exportFailed", "removeArchive", "exportDisabled", "model.exportArchive()"] {
            #expect(!page.contains(dead), "\(dead) belongs to the section now")
        }
    }

    @Test func `status report state reaches every presenter and the notice shows once`() throws {
        let state = try source(screens + "IOSAppState.swift")
        #expect(state.contains("var reportState: IOSReportState { get }"))
        #expect(state.contains("report: reportState"))
        #expect(state.contains("var statusNotice: IOSStatusNotice?"))
        let page = try source(screens + "IOSTunnelPage.swift")
        #expect(page.contains("report: model.reportState"))
        #expect(page.contains("row.copyActionTitle"))
        let shell = try source(screens + "IOSShellScreen.swift")
        #expect(try source(screens + "IOSTunnelRow.swift").contains("report: model.reportState"))
        #expect(shell.components(separatedBy: "model.statusNotice").count == 2)
        let app = try source("Apps/WGEXiOS/AppModel.swift")
        #expect(app.contains("reportState = .interrupted(lastReport: lastReportAt)"))
        #expect(app.contains("reportState = .waiting"))
        #expect(app.contains("reportState = .current"))
    }

    @Test func `a message about one tunnel stays off other tunnels' pages and the sheets`() throws {
        // Only the list and the setup's list of switches show every message, and there it names its tunnel.
        for page in ["IOSTunnelPage.swift", "IOSAppPages.swift", "IOSAddTunnel.swift", "IOSShellScreen.swift", "IOSMigrationViews.swift"] {
            let text = try source(screens + page)
            let uses = text.components(separatedBy: "model.operationMessage").dropFirst()
            #expect(uses.allSatisfy { $0.hasPrefix("(for: ") }, "\(page) shows a message without asking whose it is")
        }
    }

    @Test func `a protection page asks before its draft is dropped, whichever page opened it`() throws {
        let shell = try source(screens + "IOSShellScreen.swift")
        #expect(shell.components(separatedBy: "{ protectionDirty = $0 }").count == 3)
        #expect(try source(screens + "IOSTunnelPage.swift").contains("onDirtyChange: onDirtyChange"))
    }

    @Test func `single review keeps the later operation message`() throws {
        let add = try source(screens + "IOSAddTunnel.swift")
        let single = try #require(add.components(separatedBy: "private func singleReview").last?
            .components(separatedBy: "// MARK: Add and Activate result").first)
        #expect(single.contains("operationMessage: model.operationMessage"))
        #expect(!single.contains("safeAreaInset(edge: .bottom"), "ImportReviewScreen shows the message; no second copy")
        #expect(!single.contains("wgex.importReview.operationMessage"))
    }
}
