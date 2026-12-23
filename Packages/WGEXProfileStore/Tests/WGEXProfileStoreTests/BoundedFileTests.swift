// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import Testing
import WGEXProfileStore

/// The one reader of both apps for a file the person chose.
private struct BoundedFileTests {
    private func scratch() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-bounded-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    @Test
    func `a file of exactly the limit is read and one byte more is refused`() throws {
        let folder = try scratch()
        defer { try? FileManager.default.removeItem(at: folder) }
        let url = folder.appendingPathComponent("home.conf")
        let bytes = Data(repeating: 35, count: 64)
        try bytes.write(to: url)
        #expect(try BoundedFile.read(url, limit: 64) == bytes)
        #expect(try BoundedFile.status(of: url).st_size == 64)
        #expect(throws: ZipArchiveReader.Failure.tooLarge) { try BoundedFile.read(url, limit: 63) }
        try Data().write(to: url)
        #expect(try BoundedFile.read(url, limit: 64).isEmpty)
    }

    /// Opening a FIFO that nobody writes to would block for ever.
    @Test(.timeLimit(.minutes(1)))
    func `anything but a regular file is refused without being opened, and a link is followed`() throws {
        let folder = try scratch()
        defer { try? FileManager.default.removeItem(at: folder) }
        let fifo = folder.appendingPathComponent("pipe.conf")
        #expect(mkfifo(fifo.path, 0o600) == 0)
        for url in [folder, fifo, folder.appendingPathComponent("missing.conf")] {
            #expect(throws: CocoaError.self) { try BoundedFile.read(url, limit: 64) }
        }
        let file = folder.appendingPathComponent("home.conf")
        try Data("x".utf8).write(to: file)
        let link = folder.appendingPathComponent("link.conf")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        #expect(try BoundedFile.read(link, limit: 64) == Data("x".utf8))
    }
}
