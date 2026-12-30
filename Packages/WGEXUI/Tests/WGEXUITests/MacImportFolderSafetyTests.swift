// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXUI

    /// A folder's files are read as plain files inside that folder and nothing else: nothing is followed, and what the person
    /// is offered for the Trash is only the exact file that was read.
    @MainActor
    @Suite("Mac import of folders: nothing followed", .timeLimit(.minutes(3)))
    private struct MacImportFolderSafetyTests {
        private static let fixture = EditorFixtures.root.appendingPathComponent("conf/ipv6-dual-stack.conf")

        private func app(_ root: URL) -> MacAppModel {
            MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
        }

        private func directory(_ name: String, in root: URL) throws -> URL {
            let url = root.appendingPathComponent(name, isDirectory: true)
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
            return url
        }

        @discardableResult
        private func write(_ name: String, in directory: URL, bytes: Data? = nil) throws -> URL {
            let url = directory.appendingPathComponent(name)
            try (bytes ?? Data(contentsOf: Self.fixture)).write(to: url)
            return url
        }

        enum Replacement: CaseIterable { case linkToFile, linkToFolder, fifo, bundle }

        /// The listed `a.conf` is replaced after the folder was listed and before it is read.
        @Test(arguments: Replacement.allCases)
        func `an entry replaced after the listing is not read and never offered`(kind: Replacement) async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let chosen = try directory("Shared", in: root)
            let elsewhere = try directory("Private", in: root)
            try write("secret.conf", in: elsewhere)
            let target = try write("a.conf", in: chosen)
            try write("b.conf", in: chosen, bytes: Data(contentsOf: Self.fixture) + Data("\n# b\n".utf8))
            model.folderListed = {
                try? FileManager.default.removeItem(at: target)
                switch kind {
                case .linkToFile:
                    try? FileManager.default.createSymbolicLink(
                        at: target,
                        withDestinationURL: elsewhere.appendingPathComponent("secret.conf"),
                    )
                case .linkToFolder:
                    try? FileManager.default.createSymbolicLink(at: target, withDestinationURL: elsewhere)
                case .fifo: mkfifo(target.path, 0o600)
                case .bundle: try? FileManager.default.createDirectory(at: target, withIntermediateDirectories: false)
                }
            }
            await model.startImport([chosen]).value
            #expect(model.importReviews.map(\.name) == ["b"], "only the file that is still a file in the folder")
            #expect(model.importSession.sources.map(\.name) == ["b.conf"])
            #expect(model.importSession.skipped.contains { $0.reason == ImportCopy.notOrdinaryFile && $0.name.hasSuffix("a.conf") })
            await model.confirmAllImports()?.value
            #expect(model.importSession.trashOffers.map(\.name) == ["b.conf"], "never the replaced entry, never the folder")
        }

        /// The chosen folder itself is swapped after the listing: moved aside, with a link to another folder in its place.
        /// Nothing behind the link is read, although it holds files of the same names.
        @Test func `a chosen folder replaced by a link after the listing gives nothing`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let chosen = try directory("Shared", in: root)
            let elsewhere = try directory("Private", in: root)
            try write("a.conf", in: chosen)
            try write("a.conf", in: elsewhere, bytes: Data(contentsOf: Self.fixture) + Data("\n# private\n".utf8))
            model.folderListed = {
                try? FileManager.default.moveItem(at: chosen, to: root.appendingPathComponent("Moved", isDirectory: true))
                try? FileManager.default.createSymbolicLink(at: chosen, withDestinationURL: elsewhere)
            }
            await model.startImport([chosen]).value
            #expect(model.importReviews.isEmpty)
            #expect(model.importSession.sources.isEmpty)
            #expect(model.importSession.skipped.contains { $0.name.hasSuffix("a.conf") })
            #expect(model.importSession.trashOffers.isEmpty)
        }

        /// An archive in the folder is read from the same checked file as a configuration is: a link put in its place is
        /// not followed.
        @Test func `an archive replaced by a link after the listing is not read`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let chosen = try directory("Shared", in: root)
            let elsewhere = try directory("Private", in: root)
            let secret = try write("secret.conf", in: elsewhere)
            // An empty archive: the end-of-central-directory record alone.
            let archive = try write("z.zip", in: chosen, bytes: Data([0x50, 0x4B, 0x05, 0x06] + [UInt8](repeating: 0, count: 18)))
            try write("b.conf", in: chosen)
            model.folderListed = {
                try? FileManager.default.removeItem(at: archive)
                try? FileManager.default.createSymbolicLink(at: archive, withDestinationURL: secret)
            }
            await model.startImport([chosen]).value
            #expect(model.importReviews.map(\.name) == ["b"])
            #expect(model.importSession.sources.map(\.name) == ["b.conf"])
            #expect(model.importSession.skipped.contains { $0.reason == ImportCopy.notOrdinaryFile && $0.name.hasSuffix("z.zip") })
        }

        @Test func `the Trash button says how many files will move`() {
            #expect(ImportCopy.moveToTrash(selected: 1, of: 1) == ImportCopy.moveToTrash)
            #expect(ImportCopy.moveToTrash(selected: 2, of: 3) == "Move 2 Files to Trash")
            #expect(ImportCopy.moveToTrash(selected: 1, of: 3) == "Move 1 File to Trash")
            #expect(ImportCopy.moveToTrash(selected: 0, of: 2) == "Move 0 Files to Trash")
        }

        @Test func `a folder import offers each added file, never the folder, and an unticked file stays`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            var trashed: [URL] = []
            model.trashItem = { trashed.append($0) }
            let chosen = try directory("Tunnels", in: root)
            let first = try write("one.conf", in: chosen)
            try write("two.conf", in: chosen, bytes: Data(contentsOf: Self.fixture) + Data("\n# two\n".utf8))
            await model.startImport([chosen]).value
            await model.confirmAllImports()?.value
            let offers = model.importSession.trashOffers
            #expect(offers.map(\.name) == ["one.conf", "two.conf"])
            #expect(!offers.contains { $0.url.lastPathComponent == "Tunnels" })
            model.setTrashSelected(offers[0].id, false)
            model.moveImportSourcesToTrash()
            #expect(trashed.map(\.lastPathComponent) == ["two.conf"])
            #expect(FileManager.default.fileExists(atPath: first.path))
            #expect(!model.importing)
        }

        @Test func `a file replaced after it was read is left alone when the person answers`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            var trashed: [URL] = []
            model.trashItem = { trashed.append($0) }
            let chosen = try directory("Tunnels", in: root)
            let file = try write("one.conf", in: chosen)
            await model.startImport([chosen]).value
            await model.confirmAllImports()?.value
            try FileManager.default.removeItem(at: file)
            try write("one.conf", in: chosen, bytes: Data("not the same file".utf8))
            model.moveImportSourcesToTrash()
            #expect(trashed.isEmpty)
            #expect(model.importSession.notices == [ImportCopy.notMovedChanged("one.conf")])
        }

        @Test func `a file name from a folder is shown without control or direction characters`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let chosen = try directory("Tunnels", in: root)
            try write("taxes\u{202E}xcod.conf", in: chosen)
            try write("odd\u{202E}name.txt", in: chosen)
            await model.startImport([chosen]).value
            // The source name is what the Trash text shows; the other file is named in the Not read list.
            let shown = model.importSession.sources.map(\.name) + model.importSession.skipped.map(\.name)
            #expect(shown.count == 2 && shown.allSatisfy { !$0.unicodeScalars.contains("\u{202E}") && $0.contains("?") })
        }

        @Test func `a large folder is read through the queue, so progress counts its files`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let chosen = try directory("Many", in: root)
            for index in 0 ..< 5 {
                try write("t\(index).conf", in: chosen, bytes: Data(contentsOf: Self.fixture) + Data("\n# \(index)\n".utf8))
            }
            var totals: [Int] = []
            weak var released: MacAppModel?
            do {
                let model = app(root)
                released = model
                // Weakly: the model holds the callback.
                model.folderListed = { [weak model] in totals.append(model?.importSession.progress?.total ?? -1) }
                await model.startImport([chosen]).value
                #expect(totals == [6], "the folder itself and its five files")
                #expect(model.importReviews.count == 5 && model.importSession.progress == nil)
            }
            for _ in 0 ..< 200 where released != nil {
                await Task.yield()
            }
            #expect(released == nil)
        }
    }
#endif
