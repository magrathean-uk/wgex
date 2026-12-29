// SPDX-License-Identifier: MIT

#if os(macOS)
    import Darwin
    import Foundation
    import Testing
    import WGEXUI

    /// The export sequence through its production entry point with a stub daemon and a stub save destination.
    @MainActor
    private struct MacDiagnosticsExportTests {
        private struct DaemonDown: Error {}
        private final class Recorder {
            var fetches: [Bool] = []
            var panelNames: [String] = []
        }

        private final class Recorder2 {
            var urls: [URL] = []
        }

        private static let archive = Data((0 ..< 4096).map { UInt8(truncatingIfNeeded: $0 &* 7) })

        private static func folder() throws -> URL {
            let url = URL(filePath: NSTemporaryDirectory()).appending(path: "wgex-diag-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
            return url
        }

        private static func contents(_ folder: URL) throws -> [String] {
            try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted()
        }

        private func make(
            _ record: Recorder, reply: Result<Data, any Error> = .success(MacDiagnosticsExportTests.archive), destination: URL?,
            write: @escaping @Sendable (Data, URL) throws -> Void = MacDiagnosticsFile.write,
        ) -> MacDiagnosticsExport {
            MacDiagnosticsExport(
                fetch: { includeLogs in record.fetches.append(includeLogs); return try reply.get() },
                chooseDestination: { name in record.panelNames.append(name); return destination },
                write: write,
                errorCopy: { _ in "daemon-copy" },
            )
        }

        @Test func `success writes the daemon bytes unchanged with mode 0600 and a UTC stamped default name`() async throws {
            let folder = try Self.folder()
            defer { try? FileManager.default.removeItem(at: folder) }
            let record = Recorder()
            let target = folder.appending(path: "out.zip")
            let export = make(record, destination: target)
            export.includeLogs = false
            await export.export(at: Date(timeIntervalSince1970: 1_700_000_000))
            #expect(export.phase == .saved)
            #expect(record.fetches == [false])
            #expect(record.panelNames == ["WGEX Diagnostics 2023-11-14T221320Z.zip"])
            #expect(try Data(contentsOf: target) == Self.archive)
            var info = stat()
            #expect(stat(target.path, &info) == 0)
            #expect(info.st_mode & 0o777 == 0o600)
            #expect(try Self.contents(folder) == ["out.zip"])
        }

        /// A stored-ZIP local entry, the way the daemon's archive writer lays out `manifest.json`.
        private static func archive(manifest: String) -> Data {
            func le(_ value: Int, _ count: Int) -> [UInt8] {
                (0 ..< count).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }
            }
            let name = Array("manifest.json".utf8), body = Array(manifest.utf8)
            let header = le(0x0403_4B50, 4) + le(20, 2) + le(0, 2) + le(0, 2) + le(0, 2) + le(33, 2) + le(0, 4)
                + le(body.count, 4) + le(body.count, 4) + le(name.count, 2) + le(0, 2)
            return Data(header + name + body)
        }

        @Test func `an archive whose manifest says partial is saved with a note that details are missing`() async throws {
            let folder = try Self.folder()
            defer { try? FileManager.default.removeItem(at: folder) }
            for (manifest, partial) in [
                (#"{"notes":["pf: unavailable (tool-failed)"],"partial":true}"#, true),
                (#"{"partial":false}"#, false),
            ] {
                let export = make(
                    Recorder(),
                    reply: .success(Self.archive(manifest: manifest)),
                    destination: folder.appending(path: "a\(partial).zip"),
                )
                #expect(export.closeTitle == MacStrings.cancel)
                await export.export()
                #expect(export.phase == .saved)
                #expect(export.closeTitle == MacStrings.done)
                #expect(export.savedWithMissingDetails == partial)
                #expect(export.savedMessage.contains("missing") == partial)
            }
        }

        @Test func `the manifest is found behind a large entry, and its absence reads as complete`() {
            let name = Array("log.txt".utf8), size = 1 << 20
            let header: [UInt8] = [0x50, 0x4B, 0x03, 0x04] + Array(repeating: 0, count: 14)
            let sizes: [UInt8] = [0, 0, 0x10, 0, 0, 0, 0x10, 0, UInt8(name.count), 0, 0, 0]
            let entry = Data(header + sizes + name) + Data(repeating: 0x61, count: size)
            #expect(MacDiagnosticsFile.isPartial(entry + Self.archive(manifest: #"{"partial":true}"#)))
            #expect(!MacDiagnosticsFile.isPartial(entry + Self.archive(manifest: #"{"partial":false}"#)))
            #expect(!MacDiagnosticsFile.isPartial(entry))
        }

        @Test func `reveal in Finder shows the saved file, and only once the file is on disk`() async throws {
            let folder = try Self.folder()
            defer { try? FileManager.default.removeItem(at: folder) }
            let revealed = Recorder2()
            let target = folder.appending(path: "out.zip")
            func export(_ destination: URL?, reply: Result<Data, any Error> = .success(Self.archive)) -> MacDiagnosticsExport {
                MacDiagnosticsExport(
                    fetch: { _ in try reply.get() }, chooseDestination: { _ in destination },
                    errorCopy: { _ in "daemon-copy" }, reveal: { revealed.urls.append($0) },
                )
            }
            let cancelled = export(nil)
            await cancelled.export()
            cancelled.revealInFinder()
            let failed = export(target, reply: .failure(DaemonDown()))
            await failed.export()
            failed.revealInFinder()
            #expect(revealed.urls.isEmpty)
            #expect(failed.savedURL == nil)
            let saved = export(target)
            #expect(saved.savedURL == nil)
            saved.revealInFinder()
            #expect(revealed.urls.isEmpty)
            await saved.export()
            saved.revealInFinder()
            #expect(revealed.urls == [target])
            #expect(FileManager.default.fileExists(atPath: target.path))
            // The user attaches the file themselves; the sheet's note says so.
            #expect(MacStrings.diagnosticsAttachNote.contains("attach it to your report yourself"))
        }

        @Test func `include logs is passed to the daemon and defaults on`() async {
            let record = Recorder()
            let export = make(record, destination: nil)
            #expect(export.includeLogs)
            await export.export()
            #expect(record.fetches == [true])
        }

        @Test func `cancelling the save panel writes nothing`() async throws {
            let folder = try Self.folder()
            defer { try? FileManager.default.removeItem(at: folder) }
            let record = Recorder()
            let export = make(record, destination: nil)
            await export.export()
            #expect(export.phase == .cancelled)
            #expect(try Self.contents(folder).isEmpty)
        }

        @Test func `a daemon error shows in the sheet and never opens the save panel`() async {
            let record = Recorder()
            let export = make(record, reply: .failure(DaemonDown()), destination: URL(filePath: "/nonexistent/never.zip"))
            await export.export()
            #expect(export.phase == .failed("daemon-copy"))
            #expect(record.panelNames.isEmpty)
        }

        @Test func `a failed write reports the error and leaves no partial file`() async throws {
            let folder = try Self.folder()
            defer { try? FileManager.default.removeItem(at: folder) }
            let record = Recorder()
            // Unwritable destination: the folder does not exist, so creation fails before any byte lands.
            let missing = folder.appending(path: "absent/out.zip")
            let export = make(record, destination: missing)
            await export.export()
            #expect(export.phase == .failed(MacStrings.theDiagnosticsCouldNotBeSaved))
            #expect(try Self.contents(folder).isEmpty)
            // A read-only folder refuses the temporary file too.
            let locked = folder.appending(path: "locked")
            try FileManager.default.createDirectory(at: locked, withIntermediateDirectories: false)
            try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: locked.path)
            defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: locked.path) }
            let again = make(record, destination: locked.appending(path: "out.zip"))
            await again.export()
            #expect(again.phase == .failed(MacStrings.theDiagnosticsCouldNotBeSaved))
            #expect(try Self.contents(locked).isEmpty)
        }

        @Test func `a write that fails after the temporary file exists removes it and keeps an existing destination`() throws {
            let folder = try Self.folder()
            defer { try? FileManager.default.removeItem(at: folder) }
            // The destination is a non-empty directory: rename over it fails after the bytes were written.
            let target = folder.appending(path: "out.zip")
            try FileManager.default.createDirectory(at: target, withIntermediateDirectories: false)
            try Data("x".utf8).write(to: target.appending(path: "keep"))
            #expect(throws: MacDiagnosticsFile.WriteFailure.self) { try MacDiagnosticsFile.write(Self.archive, to: target) }
            #expect(try Self.contents(folder) == ["out.zip"])
            #expect(try Self.contents(target) == ["keep"])
        }

        @Test func `an earlier export that cannot be replaced is left as it was`() throws {
            let folder = try Self.folder()
            let target = folder.appending(path: "out.zip")
            defer {
                _ = chflags(target.path, 0)
                try? FileManager.default.removeItem(at: folder)
            }
            try Data("earlier export".utf8).write(to: target)
            // An immutable file: the new bytes are written beside it, and the rename over it is refused.
            #expect(chflags(target.path, UInt32(UF_IMMUTABLE)) == 0)
            #expect(throws: MacDiagnosticsFile.WriteFailure.self) { try MacDiagnosticsFile.write(Self.archive, to: target) }
            #expect(try Data(contentsOf: target) == Data("earlier export".utf8))
            #expect(try Self.contents(folder) == ["out.zip"])
        }

        @Test func `a second export while one runs is ignored and the sheet can be reset`() async throws {
            let gate = Gate()
            let record = Recorder()
            let export = MacDiagnosticsExport(
                // Only the first fetch waits, so that a second one let through returns and is counted instead of hanging.
                fetch: { includeLogs in
                    record.fetches.append(includeLogs)
                    if record.fetches.count == 1 { await gate.wait() }
                    return Self.archive
                },
                chooseDestination: { _ in nil },
            )
            let first = Task { await export.export() }
            for _ in 0 ..< 10000 where record.fetches.isEmpty {
                await Task.yield()
            }
            if record.fetches.isEmpty {
                await gate.open()
                await first.value
            }
            try #require(!record.fetches.isEmpty, "the export never fetched")
            #expect(export.isWorking)
            await export.export()
            #expect(record.fetches.count == 1)
            export.reset()
            #expect(export.isWorking)
            await gate.open()
            await first.value
            #expect(export.phase == .cancelled)
            export.reset()
            #expect(export.phase == .idle)
        }

        /// The production wiring the sheet uses: the shell's operations, its error copy, the real file writer.
        private func shell(_ record: Recorder, reply: Result<Data, any Error>) -> MacShellOperations {
            MacShellOperations(
                errorCopy: { _ in MacErrorCopy(.unknown) },
                exportDiagnostics: { includeLogs in record.fetches.append(includeLogs); return try reply.get() },
            )
        }

        @Test func `the production wiring saves the stub client archive`() async throws {
            let folder = try Self.folder()
            defer { try? FileManager.default.removeItem(at: folder) }
            let record = Recorder()
            let target = folder.appending(path: "out.zip")
            let export = MacDiagnosticsExport(operations: shell(record, reply: .success(Self.archive))) { name in
                record.panelNames.append(name); return target
            }
            await export.export()
            #expect(export.phase == .saved)
            #expect(record.fetches == [true])
            #expect(try Data(contentsOf: target) == Self.archive)
        }

        @Test func `the production wiring cancels, refuses and fails writes without a file`() async throws {
            let folder = try Self.folder()
            defer { try? FileManager.default.removeItem(at: folder) }
            let record = Recorder()
            let cancelled = MacDiagnosticsExport(operations: shell(record, reply: .success(Self.archive))) { _ in nil }
            await cancelled.export()
            #expect(cancelled.phase == .cancelled)
            let refused = MacDiagnosticsExport(operations: shell(record, reply: .failure(DaemonDown()))) { _ in
                record.panelNames.append("never"); return folder.appending(path: "never.zip")
            }
            await refused.export()
            #expect(refused.phase == .failed(MacErrorCopy(.unknown).message))
            #expect(record.panelNames.isEmpty)
            let broken = MacDiagnosticsExport(operations: shell(record, reply: .success(Self.archive))) { _ in
                folder.appending(path: "absent/out.zip")
            }
            await broken.export()
            #expect(broken.phase == .failed(MacStrings.theDiagnosticsCouldNotBeSaved))
            #expect(try Self.contents(folder).isEmpty)
        }

        @Test func `the strings the sheet shows are in the catalogue`() {
            #expect(MacStrings.diagnosticsContents.count == 4)
        }
    }

    private extension MacDiagnosticsExportTests {
        @Test func `a dismissed sheet asks for no destination and writes nothing`() async throws {
            let folder = try Self.folder()
            defer { try? FileManager.default.removeItem(at: folder) }
            let gate = Gate()
            let record = Recorder()
            let export = MacDiagnosticsExport(
                fetch: { includeLogs in record.fetches.append(includeLogs); await gate.wait(); return Self.archive },
                chooseDestination: { name in record.panelNames.append(name); return folder.appending(path: "out.zip") },
            )
            let running = export.start()
            while record.fetches.isEmpty {
                await Task.yield()
            }
            export.abandon()
            await gate.open()
            await running.value
            #expect(export.phase == .cancelled)
            #expect(record.panelNames.isEmpty)
            #expect(try Self.contents(folder).isEmpty)
        }

        @Test func `a sheet dismissed with the panel open writes nothing, and a later export saves`() async throws {
            let folder = try Self.folder()
            defer { try? FileManager.default.removeItem(at: folder) }
            let gate = Gate()
            let record = Recorder()
            let target = folder.appending(path: "out.zip")
            let export = MacDiagnosticsExport(
                fetch: { _ in Self.archive },
                chooseDestination: { name in record.panelNames.append(name); await gate.wait(); return target },
            )
            let running = export.start()
            while record.panelNames.isEmpty {
                await Task.yield()
            }
            export.abandon()
            await gate.open()
            await running.value
            #expect(export.phase == .cancelled)
            #expect(try Self.contents(folder).isEmpty)
            await export.start().value
            #expect(export.phase == .saved)
            #expect(try Self.contents(folder) == ["out.zip"])
        }
    }

    private actor Gate {
        private var continuation: CheckedContinuation<Void, Never>?
        private var isOpen = false
        func wait() async {
            if isOpen {
                return
            }
            await withCheckedContinuation { continuation = $0 }
        }

        func open() {
            isOpen = true
            continuation?.resume()
            continuation = nil
        }
    }
#endif
