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

        @Test func `a second import started from the menu keeps the first file's choice`() async throws {
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app()
            let first = try conf("a.conf")
            await addFirst(model, first)
            #expect(names(model) == ["a.conf"])
            model.openImport()
            #expect(model.importing && names(model) == ["a.conf"], "the sheet stays as it was")
            try model.startImport([conf("b.conf")])
            await model.importSession.task?.value
            await model.confirmAllImports()?.value
            #expect(names(model) == ["a.conf", "b.conf"])
        }

        @Test func `cancelling the second review brings the first sheet back, and closing it keeps the files`() async throws {
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app()
            let first = try conf("a.conf")
            await addFirst(model, first)
            try model.openWith([conf("b.conf")])
            #expect(model.importReviews.count == 1 && !model.importSession.showsTrashScreen)
            model.cancelImport()
            #expect(model.importing && model.importReviews.isEmpty)
            #expect(names(model) == ["a.conf"] && model.importSession.showsTrashScreen)
            model.keepImportSources()
            #expect(!model.importing)
            #expect(FileManager.default.fileExists(atPath: first.path))
        }

        @Test func `a third import lists every undecided file`() async throws {
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app()
            try await addFirst(model, conf("a.conf"))
            try model.openWith([conf("b.conf")])
            await model.confirmAllImports()?.value
            try model.openWith([conf("c.conf")])
            await model.confirmAllImports()?.value
            #expect(names(model) == ["a.conf", "b.conf", "c.conf"])
        }

        @Test func `the same file opened twice is one offer and cancelling its review keeps the first`() async throws {
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app()
            let url = try conf("a.conf")
            await addFirst(model, url)
            model.openWith([url])
            model.cancelImport()
            #expect(names(model) == ["a.conf"])
            model.openWith([url])
            await model.confirmAllImports()?.value
            #expect(names(model) == ["a.conf"])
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
