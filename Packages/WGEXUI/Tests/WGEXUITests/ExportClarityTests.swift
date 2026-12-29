// SPDX-License-Identifier: MIT

import CoreGraphics
import Foundation
import Testing
import WGEXCore
@testable import WGEXUI

/// #46: each export says what it holds, outcomes differ, and the mobile archive asks before it prepares anything.
@MainActor
private struct ExportClarityTests {
    @Test func `the three single exports and the archive are told apart before confirmation`() {
        let titles = [ExportCopy.shareTitle, ExportCopy.fileTitle, ExportCopy.qrTitle, ExportCopy.archiveTitle]
        #expect(Set(titles).count == 4)
        #expect(ExportCopy.shareNote.contains("keys left out"))
        #expect(ExportCopy.fileNote.contains("this one tunnel") && ExportCopy.fileNote.contains("private key"))
        #expect(ExportCopy.qrNote.contains("private key"))
        // The archive says plainly that it holds every tunnel's private key, before and in the confirmation.
        #expect(ExportCopy.archiveNote.contains("private key") && ExportCopy.archiveNote.contains("every tunnel"))
        #expect(ExportCopy.archiveConfirmMessage.contains("private key"))
        #expect(ExportCopy.archiveConfirmMessage.contains("every tunnel"))
    }

    @Test func `success cancellation and failure read differently and delivery is never implied`() {
        let outcomes: [ExportOutcome] = [
            .qrShown, .fileSaved(name: "Home.conf"), .archiveSaved(tunnels: 2, name: "all.zip"), .cancelled,
            .failed(.generic), .failed(.qrTooLarge), .failed(.qrGeneration), .failed(.qrNoRoom),
            .failed(.archiveTooManyTunnels), .failed(.archiveTooLarge), .failed(.archiveTunnelUnreadable(name: "Home")),
        ]
        #expect(Set(outcomes.map(\.message)).count == outcomes.count)
        #expect(outcomes.filter(\.isFailure).count == 7)
        #expect(ExportOutcome.fileSaved(name: "Home.conf").message.contains("Home.conf"))
        #expect(ExportOutcome.archiveSaved(tunnels: 1, name: "a.zip").message.contains("1 tunnel to"))
        for outcome in outcomes {
            #expect(!outcome.message.localizedCaseInsensitiveContains("sent"))
            #expect(!outcome.message.localizedCaseInsensitiveContains("delivered"))
        }
        #expect(ExportOutcome.cancelled.message == "Nothing was saved.")
    }

    private final class Recorder {
        var prepared = 0
        var discarded: [URL] = []
        var fail = false
    }

    private func flow(_ recorder: Recorder) -> ArchiveExportFlow {
        ArchiveExportFlow(
            prepare: {
                recorder.prepared += 1
                if recorder.fail { throw ExportError.fileWriteFailed }
                return URL(filePath: "/tmp/wgex-test/WireGuard.zip")
            },
            discard: { recorder.discarded.append($0) },
        )
    }

    @Test func `backing out of the confirmation never starts an archive`() {
        let recorder = Recorder()
        let flow = flow(recorder)
        flow.request()
        #expect(flow.phase == .confirming)
        #expect(recorder.prepared == 0)
        flow.cancelConfirmation()
        #expect(flow.phase == .idle)
        #expect(flow.confirm() == nil)
        #expect(recorder.prepared == 0)
    }

    @Test func `confirming prepares once and closing clears the archive`() async {
        let recorder = Recorder()
        let flow = flow(recorder)
        flow.request()
        await flow.confirm()?.value
        #expect(flow.phase == .ready(URL(filePath: "/tmp/wgex-test/WireGuard.zip")))
        #expect(recorder.prepared == 1)
        flow.request()
        #expect(flow.phase == .ready(URL(filePath: "/tmp/wgex-test/WireGuard.zip")))
        flow.close()
        #expect(flow.phase == .idle)
        #expect(recorder.discarded.count == 1)
    }

    @Test func `a failed preparation leaves a retry that asks again`() async {
        let recorder = Recorder()
        recorder.fail = true
        let flow = flow(recorder)
        flow.request()
        await flow.confirm()?.value
        #expect(flow.phase == .failed)
        recorder.fail = false
        flow.request()
        #expect(flow.phase == .confirming)
        #expect(recorder.prepared == 1)
        await flow.confirm()?.value
        #expect(recorder.prepared == 2)
        if case .ready = flow.phase {} else { Issue.record("retry did not produce an archive") }
    }

    @Test func `an archive finished after the flow was closed is discarded`() async {
        let recorder = Recorder()
        let flow = flow(recorder)
        flow.request()
        let work = flow.confirm()
        flow.close()
        await work?.value
        #expect(flow.phase == .idle)
        #expect(recorder.discarded.count == 1)
    }

    @Test func `leaving the page discards a late archive but not one in the share sheet`() async {
        let recorder = Recorder()
        let flow = flow(recorder)
        flow.request()
        let late = flow.confirm()
        flow.leavePage()
        await late?.value
        #expect(flow.phase == .idle && recorder.discarded.count == 1)
        flow.request()
        await flow.confirm()?.value
        flow.leavePage()
        #expect(flow.phase == .idle && recorder.discarded.count == 2, "finished, but the share sheet never appeared")
        flow.request()
        await flow.confirm()?.value
        flow.sheetAppeared()
        flow.leavePage()
        #expect(flow.phase == .ready(URL(filePath: "/tmp/wgex-test/WireGuard.zip")) && recorder.discarded.count == 2)
        flow.close()
        #expect(flow.phase == .idle && recorder.discarded.count == 3)
    }

    @Test func `the Mac sheet no longer has a second Done in the hosting scene`() throws {
        let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let app = try String(contentsOf: root.appending(path: "Apps/WGEXMac/WGEXMacApp.swift"), encoding: .utf8)
        let sheet = try String(contentsOf: root.appending(path: "Packages/WGEXUI/Sources/WGEXUI/Export/ExportSheet.swift"), encoding: .utf8)
        // The whole export presentation, from its `.sheet` to the end of the main window's view.
        let opening = app.components(separatedBy: ".sheet(isPresented: Binding(get: { model.exportModel != nil }")
        try #require(opening.count == 2)
        let closing = opening[1].components(separatedBy: "private struct MacOnboardingSheet")
        try #require(closing.count == 2)
        let scene = closing[0]
        #expect(scene.components(separatedBy: "ExportSheet(model: export)").count == 2)
        #expect(!scene.contains("Button") && !scene.contains(".done"))
        #expect(sheet.components(separatedBy: "EditorStrings.done").count - 1 == 2) // one button: title and control label
    }
}

#if !os(tvOS)
    /// #47: whole-pixel modules, a full border, one bitmap per payload and size, distinct failures.
    @MainActor
    private struct QRRenderingTests {
        private func matrix(bytes: Int) throws -> QRMatrix {
            try QRRendering.matrix(for: Data(repeating: 0x41, count: bytes), level: "L")
        }

        private func pixels(_ image: CGImage) throws -> [UInt8] {
            let data = try #require(image.dataProvider?.data)
            return Array(data as Data)
        }

        @Test(arguments: [8, 200, 1200, 2953])
        func `short and dense codes keep a full border and even modules`(bytes: Int) throws {
            let matrix = try matrix(bytes: bytes)
            #expect(matrix.width >= 21 && matrix.width <= 177 && (matrix.width - 21) % 4 == 0)
            for perModule in [1, 3, 7] {
                let image = try #require(QRRendering.bitmap(matrix, pixelsPerModule: perModule))
                let side = QRRendering.side(matrixWidth: matrix.width, pixelsPerModule: perModule)
                #expect(image.width == side && image.height == side)
                let data = try pixels(image)
                let border = QRRendering.quietModules * perModule
                func pixel(_ x: Int, _ y: Int) -> UInt8 { data[y * image.bytesPerRow + x] }
                // Four modules of white on every side.
                for y in 0 ..< side {
                    for x in 0 ..< side where x < border || y < border || x >= side - border || y >= side - border {
                        #expect(pixel(x, y) == 255)
                    }
                }
                // Every module is a uniform perModule x perModule block matching the matrix.
                for row in 0 ..< matrix.width {
                    for column in 0 ..< matrix.width {
                        let expected: UInt8 = matrix.modules[row * matrix.width + column] ? 0 : 255
                        let x0 = border + column * perModule, y0 = border + row * perModule
                        for dy in 0 ..< perModule {
                            for dx in 0 ..< perModule { #expect(pixel(x0 + dx, y0 + dy) == expected) }
                        }
                    }
                }
            }
        }

        @Test func `finder patterns sit at three corners`() throws {
            let matrix = try matrix(bytes: 20)
            func dark(_ r: Int, _ c: Int) -> Bool { matrix.modules[r * matrix.width + c] }
            let far = matrix.width - 1
            #expect(dark(0, 0) && dark(0, 6) && dark(6, 0) && dark(0, far) && dark(far, 0))
            #expect(!dark(1, 1) && dark(2, 2))
        }

        @Test func `whole pixels per module are chosen from the space and never fractional`() {
            #expect(QRRendering.pixelsPerModule(matrixWidth: 25, availablePixels: 33 * 10) == 10)
            #expect(QRRendering.pixelsPerModule(matrixWidth: 25, availablePixels: 33 * 10 + 32) == 10)
            #expect(QRRendering.pixelsPerModule(matrixWidth: 25, availablePixels: 33 * 10 - 1) == 9)
            #expect(QRRendering.pixelsPerModule(matrixWidth: 177, availablePixels: 184) == nil)
            #expect(QRRendering.pixelsPerModule(matrixWidth: 177, availablePixels: 185) == 1)
        }

        @Test func `an unchanged payload and size draws once and a new size draws again`() throws {
            let store = try QRImageStore(matrix: matrix(bytes: 50))
            #expect(store.image(pixelsPerModule: 6) != nil)
            for _ in 0 ..< 10 { #expect(store.image(pixelsPerModule: 6) != nil) }
            #expect(store.renders == 1)
            #expect(store.image(pixelsPerModule: 8) != nil)
            #expect(store.renders == 2)
        }

        @Test func `releasing drops the matrix and bitmap`() throws {
            let store = try QRImageStore(matrix: matrix(bytes: 50))
            _ = store.image(pixelsPerModule: 4)
            store.release()
            #expect(store.matrix == nil)
            #expect(store.image(pixelsPerModule: 4) == nil)
        }

        @Test func `too large and failed generation are different failures with different words`() {
            #expect(throws: QRFailure.tooLarge) { try QRRendering.matrix(for: Data(count: 2954), level: "L") }
            #expect(QRFailure.tooLarge.outcome != QRFailure.generationFailed.outcome)
            #expect(ExportOutcome.failed(QRFailure.tooLarge.outcome).message != ExportOutcome.failed(QRFailure.generationFailed.outcome)
                .message)
            #expect(ExportOutcome.failed(.qrNoRoom).message != ExportOutcome.failed(.qrTooLarge).message)
        }

        @Test func `the view draws a real configuration without a failure`() throws {
            let model = try ExportModel(parsed: EditorFixtures.parsed())
            model.request(.qr); model.confirm()
            #expect(try QRCodeView(payload: model.confirmedQRPayload()).failure == nil)
        }
    }
#endif
