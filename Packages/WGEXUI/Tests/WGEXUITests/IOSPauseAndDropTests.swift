// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Testing
@testable import WGEXUI

/// The sign-in window's end, and what happens to copies of dropped files.
internal struct IOSPauseAndDropTests {
    @Test
    internal func `a clock set back does not stretch the sign-in window`() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let pause = IOSSignInPause(profileID: UUID(), from: start)
        #expect(!pause.hasEnded(at: start))
        #expect(!pause.hasEnded(at: start.addingTimeInterval(60)))
        #expect(pause.hasEnded(at: start.addingTimeInterval(-60)))
    }

    @Test
    internal func `a drop that is not taken leaves no copy behind and keeps the original`() throws {
        let root = FileManager.default.temporaryDirectory
        let folder = root.appendingPathComponent(IOSDroppedFile.copyFolderPrefix + UUID().uuidString, isDirectory: true)
        let original = root.appendingPathComponent("original-\(UUID().uuidString).conf")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let copy = folder.appendingPathComponent("Dropped.conf")
        try Data("x".utf8).write(to: copy)
        try Data("x".utf8).write(to: original)
        defer { try? FileManager.default.removeItem(at: original) }
        let files = [IOSDroppedFile(url: copy, isOriginal: false), IOSDroppedFile(url: original, isOriginal: true)]
        #expect(!IOSDroppedFile.deliver(files) { _ in false })
        #expect(!FileManager.default.fileExists(atPath: folder.path))
        #expect(FileManager.default.fileExists(atPath: original.path))
    }
}
