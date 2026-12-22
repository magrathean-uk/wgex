// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// A later import while the result sheet of an earlier one is open never loses that sheet's Keep or Move to Trash choice,
    /// and nothing is trashed unless the user chooses it.
    @MainActor
    @Suite("Mac second import while the result sheet is open", .timeLimit(.minutes(2)))
    private struct MacImportSecondSheetTests {
        private let root = MacWorkflowTests.scratch()

        private func app() -> MacAppModel {
            MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
        }

        private func conf(_ name: String) throws -> URL {
            let directory = root.appendingPathComponent("files", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let url = directory.appendingPathComponent(name)
            try Data(contentsOf: EditorFixtures.root.appendingPathComponent("conf/ipv6-dual-stack.conf")).write(to: url)
            return url
        }

        /// Imports `url` and saves it, leaving the result sheet showing.
        private func addFirst(_ model: MacAppModel, _ url: URL) async {
            model.importURLs([url])
            await model.confirmAllImports()?.value
        }

        private func names(_ model: MacAppModel) -> [String] {
            model.importSession.trashOffers.map(\.name).sorted()
        }

        /// B arrives through the Finder / Open With entry point while A's result sheet is up. The sheet is not replaced and
        /// nothing is decided for the person; B's review starts once A has been answered and the sheet has gone.
        @Test func `a file opened from Finder waits until the first result sheet is answered`() async throws {
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app()
            let first = try conf("a.conf")
            let second = try conf("b.conf")
            await addFirst(model, first)
            model.openFiles([second])
            #expect(model.importing && names(model) == ["a.conf"] && model.importSession.showsTrashScreen, "A's sheet stays")
            #expect(model.importReviews.isEmpty)
            model.keepImportSources()
            #expect(!model.importing)
            model.importSheetDismissed()
            await model.importSession.task?.value
            #expect(model.importing && model.importReviews.count == 1 && !model.importSession.showsTrashScreen)
            await model.confirmAllImports()?.value
            #expect(names(model) == ["b.conf"])
            #expect(FileManager.default.fileExists(atPath: first.path) && FileManager.default.fileExists(atPath: second.path))
        }

        /// Choosing Move to Trash for A touches A alone: B, parked behind that screen, is neither trashed nor read early, and
        /// once the sheet has gone the next review offers B only.
        @Test func `moving the first file to the Trash leaves the waiting file alone and then offers only it`() async throws {
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app()
            var trashed: [String] = []
            model.trashItem = { trashed.append($0.lastPathComponent) }
            let first = try conf("a.conf")
            let second = try conf("b.conf")
            await addFirst(model, first)
            model.openFiles([second])
            #expect(ImportCopy.filesWaiting(model.deferredImportFiles.count) == "1 more file will be read after you choose.")
            model.moveImportSourcesToTrash()
            #expect(trashed == ["a.conf"])
            #expect(!model.importing)
            #expect(FileManager.default.fileExists(atPath: second.path))
            model.importSheetDismissed()
            await model.importSession.task?.value
            #expect(model.importing && model.importReviews.count == 1 && model.deferredImportFiles.isEmpty)
            await model.confirmAllImports()?.value
            #expect(names(model) == ["b.conf"])
            #expect(trashed == ["a.conf"])
            // B's own question offers B alone: the first file is not offered, or moved, a second time.
            model.moveImportSourcesToTrash()
            #expect(trashed == ["a.conf", "b.conf"])
        }

        @Test func `a file dropped on or chosen in the sheet while the result is showing waits the same way`() async throws {
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app()
            try await addFirst(model, conf("a.conf"))
            model.openImport()
            try model.startImport([conf("b.conf")])
            #expect(names(model) == ["a.conf"] && model.importReviews.isEmpty)
            #expect(model.deferredImportFiles.map(\.lastPathComponent) == ["b.conf"])
        }

        @Test func `closing the result sheet without a choice keeps the file and still reads the waiting one`() async throws {
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app()
            let first = try conf("a.conf")
            await addFirst(model, first)
            try model.openFiles([conf("b.conf")])
            model.importing = false // the window's own dismissal
            model.importSheetDismissed()
            await model.importSession.task?.value
            #expect(model.importing && model.importReviews.count == 1)
            #expect(FileManager.default.fileExists(atPath: first.path))
            #expect(model.deferredImportFiles.isEmpty)
        }

        @Test func `cancelling with nothing added still closes the sheet`() throws {
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app()
            try model.importURLs([conf("a.conf")])
            model.cancelImport()
            #expect(!model.importing && model.importReviews.isEmpty && model.importSession.sources.isEmpty)
        }
    }
#endif
