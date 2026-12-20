// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if DEBUG || WGEX_LAB_BUILD
    import Foundation
    import Testing
    @testable import WGEX
    import WGEXCore
    import WGEXTesting
    import WGEXUI

    /// The status loop's lifecycle as the shell sees it (#31). Not run in the worker's sandbox.
    @MainActor @Suite(.serialized)
    private struct IOSReportStateTests {
        @Test
        func `no report is waiting and the first report is current`() async throws {
            let model = AppModel(arguments: ["-WGEXFakeBackend"], simulator: true)
            #expect(model.reportState == .waiting)
            #expect(model.statusNotice?.kind == .waiting)
            let runner = Task { await model.run() }
            try await TunnelListSupport.until { model.reportState == .current }
            #expect(model.statusNotice == nil)
            runner.cancel()
            await runner.value
            // A cancelled loop is a closed app, not an interrupted stream.
            #expect(model.reportState == .current)
            try? FileManager.default.removeItem(at: model.container)
        }

        @Test
        func `checking again does nothing unless the report is interrupted`() async {
            let model = AppModel(arguments: ["-WGEXFakeBackend"], simulator: true)
            await model.checkStatusAgain()
            #expect(model.reportState == .waiting)
            try? FileManager.default.removeItem(at: model.container)
        }
    }
#endif
