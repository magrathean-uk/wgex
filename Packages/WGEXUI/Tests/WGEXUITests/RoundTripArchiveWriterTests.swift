// SPDX-License-Identifier: MIT

#if os(macOS)
    import Darwin
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore

    /// #13: the Mac "Export All" writer and the iOS archive writer produce the same layout, keep the person's previous export
    /// whenever they stop early, and leave no temporary file. Each check runs against both.
    @MainActor
    @Suite("B7 archive writers", .timeLimit(.minutes(2)))
    private struct RoundTripArchiveWriterTests {
        private func failure(_ error: any Error) -> String { String(describing: error) }

        private func fold(_ entry: String) -> String {
            String(entry.lowercased()).precomposedStringWithCanonicalMapping
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `names that a case or normalisation insensitive file system would merge stay distinct`(_ writer: ArchiveWriterUnderTest) {
            let names = [
                "Jos\u{E9}",
                "Jose\u{301}",
                "JOS\u{C9}",
                "jose\u{301}",
                "Home",
                "home",
                "HOME",
                "\u{130}stanbul",
                "i\u{307}stanbul",
                "日本語",
            ]
            let entries = writer.entryNames(names)
            #expect(entries.count == names.count)
            #expect(Set(entries.map(fold)).count == entries.count, "\(writer): \(entries)")
            #expect(entries.allSatisfy { $0.hasSuffix(".conf") && !$0.contains("/") })
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `long unicode names are cut on a grapheme boundary and a name that fits is untouched`(_ writer: ArchiveWriterUnderTest) {
            let family = "\u{1F1EF}\u{1F1F5}\u{301}" // a flag with a combining mark: one character of 10 bytes
            #expect(family.count == 1 && family.utf8.count == 10)
            let fits = String(repeating: "a", count: 250)
            let over = String(repeating: "a", count: 251)
            let long = String(repeating: family, count: 128)
            let entries = writer.entryNames([fits, over, long])
            #expect(entries[0] == fits + ".conf")
            #expect(entries[0].utf8.count == 255)
            // One byte over is cut back to the limit, which is the first name again, so it takes the next free number.
            #expect(entries[1] == "1.conf")
            #expect(entries[2] == String(repeating: family, count: 25) + ".conf")
            #expect(entries.allSatisfy { $0.utf8.count <= 255 })
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `names with separators, control characters and metadata-like names read back as importable names`(
            _ writer: ArchiveWriterUnderTest,
        ) async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let names = ["../Home", "a\\b", "Tab\tName", "._Looks Like Metadata", "__MACOSX", "dotted.conf", "名前 ✓", ""]
            let url = try await writer.write(names, folder.appendingPathComponent("odd.zip"), nil) { index in
                try RoundTripKit.secret(RoundTripKit.config(seed: index + 1))
            }
            let read = try ZipArchiveReader.archive(Data(contentsOf: url))
            #expect(read.map(\.0) == [".._Home", "a_b", "Tab_Name", "._Looks Like Metadata", "__MACOSX", "dotted.conf", "名前 ✓", "1"])
            for (index, entry) in read.enumerated() {
                var bytes = entry.1
                #expect(throws: Never.self) { _ = try parseWgQuick(&bytes, name: "x\(index)") }
            }
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `exactly 1024 tunnels write and read back and 1025 write nothing`(_ writer: ArchiveWriterUnderTest) async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let names = (0 ..< writer.maximumEntries).map { "T\($0)" }
            let url = try await writer.write(names, folder.appendingPathComponent("full.zip"), nil) { _ in try RoundTripKit.secret("x") }
            #expect(try ZipArchiveReader.archive(Data(contentsOf: url)).map(\.0) == names)
            let before = try FileManager.default.contentsOfDirectory(atPath: folder.path)
            await #expect(throws: (any Error).self) {
                try await writer.write(names + ["one more"], folder.appendingPathComponent("over.zip"), nil) { _ in
                    try RoundTripKit.secret("x")
                }
            }
            #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == before)
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `an entry of exactly 256 KiB is written and read back and one byte more is refused`(
            _ writer: ArchiveWriterUnderTest,
        ) async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let exact = RoundTripKit.padded(RoundTripKit.config(seed: 3, peers: 4), toBytes: writer.maximumEntryBytes)
            #expect(exact.utf8.count == 262_144)
            let url = try await writer
                .write(["Exact"], folder.appendingPathComponent("exact.zip"), nil) { _ in try RoundTripKit.secret(exact) }
            let read = try ZipArchiveReader.archive(Data(contentsOf: url))
            #expect(read.count == 1 && read[0].1 == Array(exact.utf8))
            var bytes = read[0].1
            #expect(throws: Never.self) { _ = try parseWgQuick(&bytes, name: "Exact") }
            let destination = folder.appendingPathComponent("over.zip")
            await #expect(throws: (any Error).self) {
                try await writer.write(["Over"], destination, nil) { _ in
                    try RoundTripKit.secret(RoundTripKit.padded(exact, toBytes: writer.maximumEntryBytes + 1))
                }
            }
            #expect(!FileManager.default.fileExists(atPath: destination.path))
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `the total byte bound is exact: the archive size is accepted and one byte less is refused`(
            _ writer: ArchiveWriterUnderTest,
        ) async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let names = ["A", "B", "C"]
            let text = { @Sendable (_: Int) async throws -> SecretText in try RoundTripKit.secret(String(repeating: "k", count: 60)) }
            let entryNames = writer.entryNames(names)
            let total = entryNames.reduce(0) { $0 + 30 + $1.utf8.count + 60 + 46 + $1.utf8.count } + 22
            let url = try await writer.write(names, folder.appendingPathComponent("exact.zip"), total, text)
            #expect(try Data(contentsOf: url).count == total)
            await #expect(throws: (any Error).self) { try await writer.write(
                names,
                folder.appendingPathComponent("less.zip"),
                total - 1,
                text,
            ) }
            #expect(!FileManager.default.fileExists(atPath: folder.appendingPathComponent("less.zip").path))
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test
        func `both writers produce the same bytes for the same tunnels`() async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let names = ["Home", "Home", "Büro", "Zulu"]
            var outputs: [Data] = []
            for writer in ArchiveWriterUnderTest.both {
                let url = try await writer.write(names, folder.appendingPathComponent("\(writer).zip"), nil) { index in
                    try RoundTripKit.secret(RoundTripKit.config(seed: index + 1, peers: 2))
                }
                try outputs.append(Data(contentsOf: url))
            }
            #expect(outputs[0] == outputs[1])
        }

        // MARK: Previous export survives

        private func previous(in folder: URL) throws -> (URL, Data) {
            let url = folder.appendingPathComponent("Previous.zip")
            let data = Data("previous export, byte for byte".utf8)
            try data.write(to: url)
            return (url, data)
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `a failure part way through keeps the previous export and removes the temporary file`(
            _ writer: ArchiveWriterUnderTest,
        ) async throws {
            struct Boom: Error {}
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let (url, data) = try previous(in: folder)
            await #expect(throws: Boom.self) {
                try await writer.write(["A", "B", "C"], url, nil) { index in
                    if index == 2 { throw Boom() }
                    return try RoundTripKit.secret(RoundTripKit.config(seed: index + 1))
                }
            }
            #expect(try Data(contentsOf: url) == data)
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `cancelling part way keeps the previous export and removes the temporary file`(_ writer: ArchiveWriterUnderTest) async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let (url, data) = try previous(in: folder)
            let task = Task {
                try await writer.write(["A", "B", "C"], url, nil) { index in
                    // The key reader may not notice the cancellation; the writer must.
                    if index == 1 { withUnsafeCurrentTask { $0?.cancel() } }
                    return try RoundTripKit.secret(RoundTripKit.config(seed: index + 1))
                }
            }
            await #expect(throws: CancellationError.self) { try await task.value }
            #expect(try Data(contentsOf: url) == data)
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `a task cancelled during the last entry does not replace the previous export`(_ writer: ArchiveWriterUnderTest) async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let (url, data) = try previous(in: folder)
            let task = Task {
                try await writer.write(["A"], url, nil) { _ in
                    withUnsafeCurrentTask { $0?.cancel() }
                    return try RoundTripKit.secret(RoundTripKit.config(seed: 1))
                }
            }
            await #expect(throws: CancellationError.self) { try await task.value }
            #expect(try Data(contentsOf: url) == data)
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `a late write failure keeps what was there and removes the temporary file`(_ writer: ArchiveWriterUnderTest) async throws {
            // The rename is the last step. A destination it cannot replace stands in for a volume that fills up after the
            // data was written: the failure is reported, the destination is untouched and nothing is left beside it.
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let blocker = folder.appendingPathComponent("Taken.zip", isDirectory: true)
            try FileManager.default.createDirectory(at: blocker, withIntermediateDirectories: true)
            try Data("inside".utf8).write(to: blocker.appendingPathComponent("keep"))
            await #expect(throws: (any Error).self) {
                try await writer.write(["A"], blocker, nil) { _ in try RoundTripKit.secret(RoundTripKit.config(seed: 1)) }
            }
            #expect(try Data(contentsOf: blocker.appendingPathComponent("keep")) == Data("inside".utf8))
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `a folder that cannot take a new file keeps the previous export`(_ writer: ArchiveWriterUnderTest) async throws {
            let folder = try RoundTripKit.scratch()
            defer {
                chmod(folder.path, 0o700)
                try? FileManager.default.removeItem(at: folder)
            }
            let (url, data) = try previous(in: folder)
            #expect(chmod(folder.path, 0o500) == 0)
            await #expect(throws: (any Error).self) {
                try await writer.write(["A"], url, nil) { _ in try RoundTripKit.secret(RoundTripKit.config(seed: 1)) }
            }
            chmod(folder.path, 0o700)
            #expect(try Data(contentsOf: url) == data)
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test(arguments: ArchiveWriterUnderTest.both)
        func `a successful export replaces the previous one whole, privately, and leaves nothing behind`(
            _ writer: ArchiveWriterUnderTest,
        ) async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let (url, data) = try previous(in: folder)
            _ = try await writer.write(["Only"], url, nil) { _ in try RoundTripKit.secret(RoundTripKit.config(seed: 7)) }
            let now = try Data(contentsOf: url)
            #expect(now != data && now.starts(with: [0x50, 0x4B, 0x03, 0x04]))
            var info = stat()
            #expect(stat(url.path, &info) == 0 && info.st_mode & 0o777 == 0o600)
            #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == ["Previous.zip"])
        }
    }
#endif
