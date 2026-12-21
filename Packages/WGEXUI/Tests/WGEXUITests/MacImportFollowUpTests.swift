// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// Review follow-ups for the Mac import: saving refusals, Trash offer honesty (archives with other files, links, changed
    /// or repeated files, replaced tunnels), Finder archives, oversized entries and non-regular files.
    @MainActor
    @Suite("Mac import follow-ups", .timeLimit(.minutes(3)))
    private struct MacImportFollowUpTests {
        private static let fixture = EditorFixtures.root.appendingPathComponent("conf/ipv6-dual-stack.conf")

        private func app(_ root: URL) -> MacAppModel {
            MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
        }

        private func directory(_ root: URL) throws -> URL {
            let directory = root.appendingPathComponent("files", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            return directory
        }

        private func conf(_ name: String, in root: URL) throws -> URL {
            let url = try directory(root).appendingPathComponent(name)
            try Data(contentsOf: Self.fixture).write(to: url)
            return url
        }

        /// A stored (uncompressed) archive of `(name, payload)` entries.
        private static func zip(_ entries: [(String, [UInt8])]) -> Data {
            var local = Data(), central = Data()
            func u16(_ value: Int, _ data: inout Data) {
                data.append(UInt8(truncatingIfNeeded: value)); data.append(UInt8(truncatingIfNeeded: value >> 8))
            }
            func u32(_ value: Int, _ data: inout Data) {
                u16(value & 0xFFFF, &data); u16((value >> 16) & 0xFFFF, &data)
            }
            for (name, payload) in entries {
                var crc = UInt32.max
                for byte in payload {
                    crc ^= UInt32(byte)
                    for _ in 0 ..< 8 {
                        crc = crc & 1 == 0 ? crc >> 1 : (crc >> 1) ^ 0xEDB8_8320
                    }
                }
                crc = ~crc
                let nameBytes = Array(name.utf8), offset = local.count
                u32(0x0403_4B50, &local); u16(20, &local); u16(0, &local); u16(0, &local); u32(0, &local)
                u32(Int(crc), &local); u32(payload.count, &local); u32(payload.count, &local)
                u16(nameBytes.count, &local); u16(0, &local)
                local.append(contentsOf: nameBytes); local.append(contentsOf: payload)
                u32(0x0201_4B50, &central); u16(20, &central); u16(20, &central); u16(0, &central); u16(0, &central)
                u32(0, &central); u32(Int(crc), &central); u32(payload.count, &central); u32(payload.count, &central)
                u16(nameBytes.count, &central); u16(0, &central); u16(0, &central); u16(0, &central); u16(0, &central)
                u32(0, &central); u32(offset, &central); central.append(contentsOf: nameBytes)
            }
            let start = local.count; local.append(central)
            u32(0x0605_4B50, &local); u16(0, &local); u16(0, &local)
            u16(entries.count, &local); u16(entries.count, &local)
            u32(central.count, &local); u32(start, &local); u16(0, &local)
            return local
        }

        private func archive(_ entries: [(String, [UInt8])], named name: String, in root: URL) throws -> URL {
            let url = try directory(root).appendingPathComponent(name)
            try Self.zip(entries).write(to: url)
            return url
        }

        private func fixtureBytes() throws -> [UInt8] { try Array(Data(contentsOf: Self.fixture)) }

        // MARK: Saving

        @Test func `a submission while tunnels are saving is refused with a line and nothing is queued`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let first = try conf("a.conf", in: root), late = try conf("b.conf", in: root)
            model.importURLs([first])
            model.importSaving = true
            await model.startImport([late]).value
            model.importURLs([late])
            #expect(model.importReviews.count == 1 && model.importSession.queue.isEmpty)
            #expect(model.importErrorMessage == ImportCopy.busySaving)
        }

        // MARK: Trash honesty

        @Test func `an archive with files that were not imported is not offered and says why`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            var trashed: [URL] = []
            model.trashItem = { trashed.append($0) }
            let zip = try archive([("office.conf", fixtureBytes()), ("README.txt", [65]), ("notes/", [])], named: "export.zip", in: root)
            model.importURLs([zip])
            await model.confirmAllImports()?.value
            #expect(model.importSession.trashOffers.isEmpty)
            #expect(model.importSession.notices == [ImportCopy.notOfferedOtherFiles("export.zip", count: 1)])
            #expect(model.importing, "the sheet stays to explain")
            model.keepImportSources()
            #expect(trashed.isEmpty && !model.importing && model.importReviews.isEmpty)
        }

        @Test func `finder metadata entries are skipped and the archive is still offered`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let zip = try archive([
                ("office.conf", fixtureBytes()), ("__MACOSX/", []), ("__MACOSX/._office.conf", [0, 5, 0x16, 7, 0, 2]),
                ("sub/._other.conf", [0, 5, 0x16, 7]),
            ], named: "finder.zip", in: root)
            model.importURLs([zip])
            #expect(model.importReviews.map(\.name) == ["office"])
            #expect(model.importSession.skipped.isEmpty)
            await model.confirmAllImports()?.value
            #expect(model.importSession.trashOffers.map(\.url) == [zip] && model.importSession.notices.isEmpty)
        }

        @Test func `an oversized entry is named as the reason and not the archive`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let big = [UInt8](repeating: 35, count: ZipArchiveReader.maximumEntryBytes + 1)
            let zip = try archive([("a.conf", fixtureBytes()), ("big.conf", big)], named: "big.zip", in: root)
            model.importURLs([zip])
            #expect(model.importReviews.isEmpty)
            #expect(model.importSession.skipped.map(\.reason) == [ImportCopy.archiveEntryTooLarge])
        }

        @Test func `a link is read but never offered, and the notice names the file it leads to`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            var trashed: [URL] = []
            model.trashItem = { trashed.append($0) }
            let target = try conf("real.conf", in: root)
            let link = try directory(root).appendingPathComponent("wg0.conf")
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
            model.importURLs([link])
            #expect(model.importReviews.count == 1)
            await model.confirmAllImports()?.value
            #expect(model.importSession.trashOffers.isEmpty)
            #expect(model.importSession.notices == [ImportCopy.notOfferedLink("real.conf", link: "wg0.conf")])
            #expect(trashed.isEmpty && model.importing)
        }

        @Test func `a file rewritten while the offer is open is not moved`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            var trashed: [URL] = []
            model.trashItem = { trashed.append($0) }
            let url = try conf("a.conf", in: root)
            model.importURLs([url])
            await model.confirmAllImports()?.value
            #expect(model.importSession.trashOffers.count == 1)
            try (Data(contentsOf: Self.fixture) + Data("# new\n".utf8)).write(to: url)
            model.moveImportSourcesToTrash()
            #expect(trashed.isEmpty)
            #expect(model.importSession.notices == [ImportCopy.notMovedChanged("a.conf")])
            #expect(model.importing, "the sheet says so before it closes")
        }

        @Test func `the same file twice is one offer and a file already gone counts as moved`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let url = try conf("a.conf", in: root)
            model.importURLs([url, url])
            await model.confirmAllImports()?.value
            #expect(model.importReviews.isEmpty)
            #expect(model.importSession.trashOffers.count == 1)
            model.trashItem = { _ in throw CocoaError(.fileNoSuchFile) }
            model.moveImportSourcesToTrash()
            #expect(!model.importSession.trashFailed && !model.importing)
        }

        @Test func `a file whose tunnel a later import overwrote is not offered`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            try model.importURLs([conf("a.conf", in: root), conf("b.conf", in: root)])
            let id = UUID()
            model.importDidAdd(model.importReviews[0], as: "a", id: id)
            model.importDidAdd(model.importReviews[1], as: "a", id: id)
            #expect(model.offerTrashForAddedSources())
            #expect(model.importSession.trashOffers.map(\.name) == ["b.conf"])
            #expect(model.importSession.notices == [ImportCopy.notOfferedReplaced("a.conf")])
        }

        // MARK: Reads

        @Test func `a fifo is refused without being opened`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let fifo = try directory(root).appendingPathComponent("pipe.conf")
            #expect(mkfifo(fifo.path, 0o600) == 0)
            model.importURLs([fifo])
            #expect(model.importReviews.isEmpty && model.importSession.skipped.map(\.reason) == [ImportCopy.unreadable])
        }

        @Test func `an oversized file is refused by its size`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let url = try directory(root).appendingPathComponent("big.conf")
            try Data(count: MacImportSources.maximumConfBytes + 1).write(to: url)
            #expect(throws: MacImportSources.Failure.tooLarge) {
                _ = try MacImportSources.readBounded(url, limit: MacImportSources.maximumConfBytes)
            }
        }

        // MARK: Final re-check

        private func hookConf(_ hook: String, named name: String, in root: URL) throws -> URL {
            let text = try String(contentsOf: Self.fixture, encoding: .utf8)
            let url = try directory(root).appendingPathComponent(name)
            try Data(text.replacingOccurrences(of: "[Interface]\n", with: "[Interface]\n\(hook)\n").utf8).write(to: url)
            return url
        }

        @Test func `a file whose hook was removed for key material is not offered and says why`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            var trashed: [URL] = []
            model.trashItem = { trashed.append($0) }
            let url = try hookConf("PostUp = echo \(String(repeating: "C", count: 43))=", named: "keys.conf", in: root)
            model.importURLs([url])
            #expect(model.importReviews.first?.removedKeyMaterialHook == true)
            await model.confirmAllImports()?.value
            #expect(model.importSession.trashOffers.isEmpty)
            #expect(model.importSession.notices == [ImportCopy.notOfferedKeyHook("keys.conf")])
            #expect(model.importing && trashed.isEmpty)
            // A harmless hook does not hold the file back.
            let other = try hookConf("PostUp = echo up", named: "plain.conf", in: root)
            let second = app(root)
            second.importURLs([other])
            await second.confirmAllImports()?.value
            #expect(second.importSession.trashOffers.map(\.name) == ["plain.conf"])
        }

        @Test func `a paste during a save is refused with the saving line`() {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            model.importSaving = true
            model.pasteImport()
            #expect(model.importReviews.isEmpty && model.importErrorMessage == ImportCopy.busySaving)
        }

        @Test func `open with during a save leaves a not-read line and keeps the sheet open afterwards`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let url = try conf("late.conf", in: root)
            model.importSaving = true
            model.openWith([url])
            model.openWith([url])
            #expect(model.importReviews.isEmpty && model.importSession.queue.isEmpty)
            #expect(model.importSession.skipped.map(\.name) == ["late.conf"])
            #expect(model.importSession.skipped.map(\.reason) == [ImportCopy.notReadWhileSaving])
            model.importSaving = false
            #expect(model.offerTrashForAddedSources(), "with nothing else to show, the sheet stays for the line")
        }
    }

    private extension MacImportFollowUpTests {
        @Test func `open with on the trash screen reads the file and offers both files together afterwards`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let first = try conf("a.conf", in: root), late = try conf("b.conf", in: root)
            model.importURLs([first])
            await model.confirmAllImports()?.value
            #expect(model.importSession.showsTrashScreen)
            model.openWith([late])
            // Read, not skipped: the review is up and nothing was moved or lost.
            #expect(model.importReviews.count == 1 && model.importSession.skipped.isEmpty)
            #expect(model.importErrorMessage == nil && !model.importSession.showsTrashScreen)
            await model.confirmAllImports()?.value
            #expect(model.importSession.trashOffers.map(\.name).sorted() == ["a.conf", "b.conf"])
            #expect(model.importSession.skipped.isEmpty)
        }

        @Test func `a pasted tunnel that replaces a file's tunnel marks that file`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            try model.importURLs([conf("a.conf", in: root), conf("b.conf", in: root)])
            let id = UUID()
            model.importDidAdd(model.importReviews[0], as: "a", id: id)
            model.importReviews[1].sourceID = nil
            model.importDidAdd(model.importReviews[1], as: "a", id: id)
            #expect(model.importSession.sources[0].replaced)
            #expect(model.importSession.savedFrom[id] == nil)
            #expect(!model.offerTrashForAddedSources() || model.importSession.trashOffers.isEmpty)
            #expect(model.importSession.notices == [ImportCopy.notOfferedReplaced("a.conf")])
        }

        @Test func `only real apple double entries are skipped as metadata`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let zip = try archive([
                ("office.conf", fixtureBytes()), ("__MACOSX/._office.conf", [0, 5, 0x16, 7, 9]),
                ("__MACOSX/real.conf", fixtureBytes()), ("sub/._kept.conf", fixtureBytes()),
            ], named: "named.zip", in: root)
            model.importURLs([zip])
            #expect(Set(model.importReviews.map(\.name)) == ["office", "real", "._kept"])
            await model.confirmAllImports()?.value
            #expect(model.importSession.trashOffers.map(\.url) == [zip])
            // A metadata-looking file that is not AppleDouble and not a configuration is another file.
            let junk = try archive([("office.conf", fixtureBytes()), ("._junk", [1, 2, 3])], named: "junk.zip", in: root)
            let second = app(root)
            second.importURLs([junk])
            await second.confirmAllImports()?.value
            #expect(second.importSession.notices == [ImportCopy.notOfferedOtherFiles("junk.zip", count: 1)])
        }

        @Test func `the status menu Add does not clear a session that is saving or reading`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            try model.importURLs([conf("a.conf", in: root)])
            model.importing = true
            model.importSaving = true
            model.openImport()
            #expect(model.importReviews.count == 1 && model.importing)
            model.importSaving = false
            let task = try model.startImport([conf("b.conf", in: root)])
            #expect(model.importSession.isPreparing)
            model.openImport()
            #expect(model.importSession.isPreparing && model.importReviews.count == 1)
            await task.value
            #expect(model.importReviews.count == 2)
            model.openImport()
            #expect(model.importReviews.isEmpty, "an idle sheet still starts clean")
        }

        @Test func `a large file that is not a conf is not called a conf`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let url = try directory(root).appendingPathComponent("big.txt")
            try Data(count: MacImportSources.maximumConfBytes + 1).write(to: url)
            model.importURLs([url])
            #expect(model.importSession.skipped.map(\.reason) == [ImportCopy.fileTooLarge])
        }

        // MARK: Hook lines on the shared review screen

        @Test func `the review screen says what happened to each kind of hook`() throws {
            func lines(_ hooks: String) throws -> [String] {
                let text = try String(contentsOf: Self.fixture, encoding: .utf8)
                var bytes = Array(text.replacingOccurrences(of: "[Interface]\n", with: "[Interface]\n\(hooks)\n").utf8)
                let parsed = try parseWgQuick(&bytes, name: "Hooks")
                return ImportReviewScreen.hookLines(for: parsed.diagnostics)
            }
            #expect(try lines("PostUp = echo up") == [EditorStrings.hookRetainedNotRun])
            #expect(try lines("PostUp =") == [EditorStrings.hookRemovedEmpty])
            #expect(try lines("PostUp = echo \(String(repeating: "C", count: 43))=") == [EditorStrings.hookRemovedKeyMaterial])
            #expect(try lines("").isEmpty)
        }
    }
#endif
