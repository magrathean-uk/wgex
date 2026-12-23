// SPDX-License-Identifier: MIT

#if os(macOS)
    import Darwin
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore

    /// #13: the archive writer of both apps keeps the person's previous export whenever it stops early, and leaves no temporary
    /// file.
    @MainActor
    @Suite("B7 archive writer", .timeLimit(.minutes(2)))
    private struct RoundTripArchiveWriterTests {
        private func failure(_ error: any Error) -> String { String(describing: error) }

        private func fold(_ entry: String) -> String {
            String(entry.lowercased()).precomposedStringWithCanonicalMapping
        }

        @Test
        func `names that a case or normalisation insensitive file system would merge stay distinct`() {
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
            let entries = TunnelArchive.entryNames(for: names)
            #expect(entries.count == names.count)
            #expect(Set(entries.map(fold)).count == entries.count, "\(entries)")
            #expect(entries.allSatisfy { $0.hasSuffix(".conf") && !$0.contains("/") })
        }

        @Test
        func `long unicode names are cut on a grapheme boundary and a name that fits is untouched`() {
            let family = "\u{1F1EF}\u{1F1F5}\u{301}" // a flag with a combining mark: one character of 10 bytes
            #expect(family.count == 1 && family.utf8.count == 10)
            let fits = String(repeating: "a", count: 250)
            let over = String(repeating: "a", count: 251)
            let long = String(repeating: family, count: 128)
            let entries = TunnelArchive.entryNames(for: [fits, over, long])
            #expect(entries[0] == fits + ".conf")
            #expect(entries[0].utf8.count == 255)
            // One byte over is cut back to the limit, which is the first name again, so it takes the next free number.
            #expect(entries[1] == "1.conf")
            #expect(entries[2] == String(repeating: family, count: 25) + ".conf")
            #expect(entries.allSatisfy { $0.utf8.count <= 255 })
        }

        @Test
        func `names with separators, control characters and metadata-like names read back as importable names`() async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let names = ["../Home", "a\\b", "Tab\tName", "._Looks Like Metadata", "__MACOSX", "dotted.conf", "名前 ✓", ""]
            let url = try await TunnelArchive.write(names: names, to: folder.appendingPathComponent("odd.zip")) { index in
                try RoundTripKit.secret(RoundTripKit.config(seed: index + 1))
            }
            let read = try ZipArchiveReader.archive(Data(contentsOf: url))
            #expect(read.map(\.0) == [".._Home", "a_b", "Tab_Name", "._Looks Like Metadata", "__MACOSX", "dotted.conf", "名前 ✓", "1"])
            for (index, entry) in read.enumerated() {
                var bytes = entry.1
                #expect(throws: Never.self) { _ = try parseWgQuick(&bytes, name: "x\(index)") }
            }
        }

        @Test
        func `exactly 1024 tunnels write and read back and 1025 write nothing`() async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let names = (0 ..< TunnelArchive.maximumEntries).map { "T\($0)" }
            let url = try await TunnelArchive.write(names: names, to: folder.appendingPathComponent("full.zip")) { _ in
                try RoundTripKit.secret("x")
            }
            #expect(try ZipArchiveReader.archive(Data(contentsOf: url)).map(\.0) == names)
            let before = try FileManager.default.contentsOfDirectory(atPath: folder.path)
            await #expect(throws: (any Error).self) {
                try await TunnelArchive.write(names: names + ["one more"], to: folder.appendingPathComponent("over.zip")) { _ in
                    try RoundTripKit.secret("x")
                }
            }
            #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == before)
        }

        @Test
        func `an entry of exactly 256 KiB is written and read back and one byte more is refused`() async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let exact = RoundTripKit.padded(RoundTripKit.config(seed: 3, peers: 4), toBytes: TunnelArchive.maximumEntryBytes)
            #expect(exact.utf8.count == 262_144)
            let url = try await TunnelArchive
                .write(names: ["Exact"], to: folder.appendingPathComponent("exact.zip")) { _ in try RoundTripKit.secret(exact) }
            let read = try ZipArchiveReader.archive(Data(contentsOf: url))
            #expect(read.count == 1 && read[0].1 == Array(exact.utf8))
            var bytes = read[0].1
            #expect(throws: Never.self) { _ = try parseWgQuick(&bytes, name: "Exact") }
            let destination = folder.appendingPathComponent("over.zip")
            await #expect(throws: (any Error).self) {
                try await TunnelArchive.write(names: ["Over"], to: destination) { _ in
                    try RoundTripKit.secret(RoundTripKit.padded(exact, toBytes: TunnelArchive.maximumEntryBytes + 1))
                }
            }
            #expect(!FileManager.default.fileExists(atPath: destination.path))
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test
        func `the total byte bound is exact: the archive size is accepted and one byte less is refused`() async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let names = ["A", "B", "C"]
            let text = { @Sendable (_: Int) async throws -> SecretText in try RoundTripKit.secret(String(repeating: "k", count: 60)) }
            let entryNames = TunnelArchive.entryNames(for: names)
            let total = entryNames.reduce(0) { $0 + 30 + $1.utf8.count + 60 + 46 + $1.utf8.count } + 22
            let destination = folder.appendingPathComponent("exact.zip")
            let url = try await TunnelArchive.write(names: names, to: destination, byteLimit: total, text: text)
            #expect(try Data(contentsOf: url).count == total)
            await #expect(throws: (any Error).self) { try await TunnelArchive.write(
                names: names,
                to: folder.appendingPathComponent("less.zip"),
                byteLimit: total - 1,
                text: text,
            ) }
            #expect(!FileManager.default.fileExists(atPath: folder.appendingPathComponent("less.zip").path))
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        // MARK: Previous export survives

        private func previous(in folder: URL) throws -> (URL, Data) {
            let url = folder.appendingPathComponent("Previous.zip")
            let data = Data("previous export, byte for byte".utf8)
            try data.write(to: url)
            return (url, data)
        }

        @Test
        func `a failure part way through keeps the previous export and removes the temporary file`() async throws {
            struct Boom: Error {}
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let (url, data) = try previous(in: folder)
            await #expect(throws: Boom.self) {
                try await TunnelArchive.write(names: ["A", "B", "C"], to: url) { index in
                    if index == 2 { throw Boom() }
                    return try RoundTripKit.secret(RoundTripKit.config(seed: index + 1))
                }
            }
            #expect(try Data(contentsOf: url) == data)
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test
        func `cancelling part way keeps the previous export and removes the temporary file`() async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let (url, data) = try previous(in: folder)
            let task = Task {
                try await TunnelArchive.write(names: ["A", "B", "C"], to: url) { index in
                    // The key reader may not notice the cancellation; the writer must.
                    if index == 1 { withUnsafeCurrentTask { $0?.cancel() } }
                    return try RoundTripKit.secret(RoundTripKit.config(seed: index + 1))
                }
            }
            await #expect(throws: CancellationError.self) { try await task.value }
            #expect(try Data(contentsOf: url) == data)
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test
        func `a task cancelled during the last entry does not replace the previous export`() async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let (url, data) = try previous(in: folder)
            let task = Task {
                try await TunnelArchive.write(names: ["A"], to: url) { _ in
                    withUnsafeCurrentTask { $0?.cancel() }
                    return try RoundTripKit.secret(RoundTripKit.config(seed: 1))
                }
            }
            await #expect(throws: CancellationError.self) { try await task.value }
            #expect(try Data(contentsOf: url) == data)
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test
        func `a late write failure keeps what was there and removes the temporary file`() async throws {
            // The rename is the last step. A destination it cannot replace stands in for a volume that fills up after the
            // data was written: the failure is reported, the destination is untouched and nothing is left beside it.
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let blocker = folder.appendingPathComponent("Taken.zip", isDirectory: true)
            try FileManager.default.createDirectory(at: blocker, withIntermediateDirectories: true)
            try Data("inside".utf8).write(to: blocker.appendingPathComponent("keep"))
            await #expect(throws: (any Error).self) {
                try await TunnelArchive.write(names: ["A"], to: blocker) { _ in try RoundTripKit.secret(RoundTripKit.config(seed: 1)) }
            }
            #expect(try Data(contentsOf: blocker.appendingPathComponent("keep")) == Data("inside".utf8))
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test
        func `a folder that cannot take a new file keeps the previous export`() async throws {
            let folder = try RoundTripKit.scratch()
            defer {
                chmod(folder.path, 0o700)
                try? FileManager.default.removeItem(at: folder)
            }
            let (url, data) = try previous(in: folder)
            #expect(chmod(folder.path, 0o500) == 0)
            await #expect(throws: (any Error).self) {
                try await TunnelArchive.write(names: ["A"], to: url) { _ in try RoundTripKit.secret(RoundTripKit.config(seed: 1)) }
            }
            chmod(folder.path, 0o700)
            #expect(try Data(contentsOf: url) == data)
            #expect(try RoundTripKit.leftovers(folder).isEmpty)
        }

        @Test
        func `a successful export replaces the previous one whole, privately, and leaves nothing behind`() async throws {
            let folder = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: folder) }
            let (url, data) = try previous(in: folder)
            _ = try await TunnelArchive.write(names: ["Only"], to: url) { _ in try RoundTripKit.secret(RoundTripKit.config(seed: 7)) }
            let now = try Data(contentsOf: url)
            #expect(now != data && now.starts(with: [0x50, 0x4B, 0x03, 0x04]))
            var info = stat()
            #expect(stat(url.path, &info) == 0 && info.st_mode & 0o777 == 0o600)
            #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == ["Previous.zip"])
        }
    }
#endif
