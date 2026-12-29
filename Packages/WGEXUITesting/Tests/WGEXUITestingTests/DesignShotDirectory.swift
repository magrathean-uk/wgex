// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

import Darwin
import Foundation
import Testing

/// Where design pictures may go: anywhere but the repository. Both picture suites create their directory through this.
internal enum DesignShotDirectory {
    internal struct Refused: Error {}

    private static let checkout = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    /// Creates `path` unless it is `repository` or lies in it, also through a link. Nothing is created when it is refused.
    internal static func create(_ path: String, outside repository: URL = checkout) throws -> URL {
        let directory = URL(filePath: path, directoryHint: .isDirectory)
        // ".." would make the walk up the path mean something else than the file system does.
        guard !directory.pathComponents.contains("..") else { throw Refused() }
        var ancestor = directory.absoluteURL
        while !FileManager.default.fileExists(atPath: ancestor.path), ancestor.pathComponents.count > 1 {
            ancestor.deleteLastPathComponent()
        }
        ancestor = ancestor.resolvingSymlinksInPath()
        let root = try identity(repository)
        while true {
            guard try identity(ancestor) != root else { throw Refused() }
            guard ancestor.pathComponents.count > 1 else { break }
            ancestor.deleteLastPathComponent()
        }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    private static func identity(_ url: URL) throws -> [UInt64] {
        var info = stat()
        guard stat(url.path, &info) == 0 else { throw Refused() }
        return [UInt64(info.st_dev), UInt64(info.st_ino)]
    }
}

private struct DesignShotDirectoryTests {
    @Test
    func `a directory in the repository is refused and not created`() throws {
        let files = FileManager.default
        let scratch = files.temporaryDirectory.appending(path: "wgex-shots-\(UUID().uuidString)", directoryHint: .isDirectory)
        defer { try? files.removeItem(at: scratch) }
        let repository = scratch.appending(path: "repository", directoryHint: .isDirectory)
        let docs = repository.appending(path: "docs", directoryHint: .isDirectory)
        try files.createDirectory(at: docs, withIntermediateDirectories: true)
        let alias = scratch.appending(path: "alias")
        try files.createSymbolicLink(at: alias, withDestinationURL: docs)
        #expect(throws: DesignShotDirectory.Refused.self) {
            _ = try DesignShotDirectory.create(repository.path, outside: repository)
        }
        for inside in [repository.appending(path: "new/shots"), alias.appending(path: "shots")] {
            #expect(throws: DesignShotDirectory.Refused.self) {
                _ = try DesignShotDirectory.create(inside.path, outside: repository)
            }
            #expect(!files.fileExists(atPath: inside.path))
        }
        // A sibling whose name starts the same is outside.
        let sibling = scratch.appending(path: "repository-shots/new", directoryHint: .isDirectory)
        _ = try DesignShotDirectory.create(sibling.path, outside: repository)
        #expect(files.fileExists(atPath: sibling.path))
    }
}
