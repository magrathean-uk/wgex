// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXUI

    /// A folder, chosen or dropped, is the `.conf` and `.zip` files directly inside it, read like an archive.
    @MainActor
    @Suite("Mac import of folders", .timeLimit(.minutes(3)))
    private struct MacImportFolderTests {
        private static let fixture = EditorFixtures.root.appendingPathComponent("conf/ipv6-dual-stack.conf")

        private func app(_ root: URL) -> MacAppModel {
            MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
        }

        private func folder(_ name: String, in root: URL) throws -> URL {
            let url = root.appendingPathComponent(name, isDirectory: true)
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
            return url
        }

        private func write(_ bytes: [UInt8], _ name: String, in directory: URL) throws -> URL {
            let url = directory.appendingPathComponent(name)
            try Data(bytes).write(to: url)
            return url
        }

        private func fixtureBytes() throws -> [UInt8] { try Array(Data(contentsOf: Self.fixture)) }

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

        // MARK: What is read

        @Test func `a folder reads the conf and zip files directly inside it, in name order, and lists the rest`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let directory = try folder("Tunnels", in: root)
            for name in ["b.conf", "a10.conf", "a2.CONF", ".hidden.conf", "notes.txt"] {
                _ = try write(fixtureBytes(), name, in: directory)
            }
            _ = try write([1], "z.zip", in: directory)
            try FileManager.default.createDirectory(at: directory.appendingPathComponent("deeper"), withIntermediateDirectories: true)
            _ = try write(fixtureBytes(), "inner.conf", in: directory.appendingPathComponent("deeper"))
            try FileManager.default.createSymbolicLink(
                at: directory.appendingPathComponent("link.conf"), withDestinationURL: directory.appendingPathComponent("b.conf"),
            )
            try FileManager.default.createDirectory(at: directory.appendingPathComponent("bundle.conf"), withIntermediateDirectories: true)
            let contents = try MacImportFolder.read(directory)
            #expect(contents.files.map(\.lastPathComponent) == ["a2.CONF", "a10.conf", "b.conf", "z.zip"])
            #expect(contents.others == ["notes.txt"])
            #expect(contents.notOrdinary == ["bundle.conf", "deeper", "link.conf"], "named, never opened")
        }

        @Test func `a dropped folder becomes one review per file and names what it did not read`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let directory = try folder("Tunnels", in: root)
            _ = try write(fixtureBytes(), "office.conf", in: directory)
            _ = try write(fixtureBytes(), "home.conf", in: directory)
            _ = try write([65], "README.txt", in: directory)
            await model.startImport([directory]).value
            #expect(model.importReviews.map(\.name) == ["home", "office"])
            #expect(model.importReviews.allSatisfy { $0.canImport })
            #expect(model.importSession.skipped.map(\.name) == ["Tunnels › README.txt"])
            #expect(model.importSession.sources.map(\.name) == ["home.conf", "office.conf"])
        }

        @Test func `a zip inside a folder is read as an archive, UTF-16 files included`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let directory = try folder("Export", in: root)
            let text = try String(decoding: fixtureBytes(), as: UTF8.self)
            let utf16: [UInt8] = [0xFF, 0xFE] + Array(text.utf16).flatMap { unit -> [UInt8] in [UInt8(unit & 0xFF), UInt8(unit >> 8)] }
            try Self.zip([("wide.conf", utf16)]).write(to: directory.appendingPathComponent("wide.zip"))
            model.importURLs([directory])
            #expect(model.importReviews.map(\.name) == ["wide"] && model.importReviews.allSatisfy { $0.canImport })
        }

        // MARK: What is said

        @Test(arguments: [false, true])
        func `an empty folder or one with nothing importable is named and says so`(withOtherFiles: Bool) throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let directory = try folder("Empty", in: root)
            if withOtherFiles {
                _ = try write([65], "notes.txt", in: directory)
                try FileManager.default.createDirectory(at: directory.appendingPathComponent("sub"), withIntermediateDirectories: true)
            }
            model.importURLs([directory])
            #expect(model.importReviews.isEmpty)
            let row = try #require(model.importSession.skipped.first { $0.name == "Empty" })
            #expect(row.reason == ImportCopy.folderNothing)
        }

        // MARK: Limits are an archive's

        @Test func `a folder over an archive's limits is refused whole and named`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let directory = try folder("Big", in: root)
            _ = try write(fixtureBytes(), "ok.conf", in: directory)
            let big = try write([UInt8](repeating: 35, count: ZipArchiveReader.maximumEntryBytes + 1), "big.conf", in: directory)
            #expect(throws: MacImportFolder.Failure.tooLarge(.fileSize)) { _ = try MacImportFolder.read(directory) }
            let model = app(root)
            model.importURLs([directory])
            #expect(model.importReviews.isEmpty)
            #expect(model.importSession.skipped.map(\.reason) == [ImportCopy.folderFileTooLarge], "names the limit it hit")
            try FileManager.default.removeItem(at: big)
            #expect(try MacImportFolder.read(directory).files.count == 1)
        }

        @Test func `more files than an archive holds is too large, exactly that many is not`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let directory = try folder("Many", in: root)
            for index in 0 ..< ZipArchiveReader.maximumEntries {
                _ = try write([35], "t\(index).conf", in: directory)
            }
            #expect(try MacImportFolder.read(directory).files.count == ZipArchiveReader.maximumEntries)
            _ = try write([35], "one-more.conf", in: directory)
            #expect(throws: MacImportFolder.Failure.tooLarge(.files)) { _ = try MacImportFolder.read(directory) }
        }

        @Test func `hidden entries count toward the entries examined`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let directory = try folder("Hidden", in: root)
            _ = try write([35], "t.conf", in: directory)
            for index in 0 ... MacImportFolder.maximumExamined {
                try FileManager.default.createDirectory(
                    at: directory.appendingPathComponent(".h\(index)"), withIntermediateDirectories: false,
                )
            }
            #expect(throws: MacImportFolder.Failure.tooLarge(.entries)) { _ = try MacImportFolder.read(directory) }
        }
    }
#endif
