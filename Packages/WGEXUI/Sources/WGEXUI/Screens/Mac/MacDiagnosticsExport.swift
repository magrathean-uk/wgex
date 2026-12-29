// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import Darwin
    import Foundation
    import Observation

    /// Diagnostics export sequence: ask the daemon for its archive, ask for a destination, write the archive unchanged.
    /// Nothing reaches the destination unless the whole archive was written.
    @MainActor @Observable
    public final class MacDiagnosticsExport {
        public enum Phase: Equatable {
            case idle, working, saved, cancelled
            /// The sheet shows this message and stays open.
            case failed(String)
        }

        public var includeLogs = true
        public private(set) var phase = Phase.idle
        /// Where the archive was written; set only once it is on disk, so Reveal in Finder always has a file to show.
        public private(set) var savedURL: URL?
        /// True when the saved archive's manifest says some details are missing; the result message must then say so.
        public private(set) var savedWithMissingDetails = false
        /// True once the file is being written, which cannot be called off: the sheet stays until the result shows.
        public private(set) var isWriting = false
        /// The result line for a saved archive: complete, or saved with some details missing.
        public var savedMessage: String {
            savedWithMissingDetails ? MacStrings.diagnosticsSavedPartial : MacStrings.diagnosticsSaved
        }

        /// The closing button's title, which is also its spoken and Voice Control name.
        public var closeTitle: String {
            phase == .saved ? MacStrings.done : MacStrings.cancel
        }

        @ObservationIgnored private let reveal: (URL) -> Void
        @ObservationIgnored private let fetch: (Bool) async throws -> Data
        @ObservationIgnored private let chooseDestination: (String) async -> URL?
        @ObservationIgnored private let write: @Sendable (Data, URL) throws -> Void
        @ObservationIgnored private let copy: (any Error) -> String
        @ObservationIgnored private var running: Task<Void, Never>?

        /// `fetch` is `MacShellOperations.exportDiagnostics`; `chooseDestination` shows the save panel for a default name.
        public init(
            fetch: @escaping (Bool) async throws -> Data,
            chooseDestination: @escaping (String) async -> URL?,
            write: @escaping @Sendable (Data, URL) throws -> Void = MacDiagnosticsFile.write,
            errorCopy: @escaping (any Error) -> String = { MacErrorCopy(error: $0).message },
            reveal: @escaping (URL) -> Void = { NSWorkspace.shared.activateFileViewerSelecting([$0]) },
        ) {
            self.reveal = reveal
            self.fetch = fetch
            self.chooseDestination = chooseDestination
            self.write = write
            copy = errorCopy
        }

        /// The production wiring: the shell's daemon operation and its error copy.
        public convenience init(
            operations: MacShellOperations,
            chooseDestination: @escaping (String) async -> URL?,
            write: @escaping @Sendable (Data, URL) throws -> Void = MacDiagnosticsFile.write,
            reveal: @escaping (URL) -> Void = { NSWorkspace.shared.activateFileViewerSelecting([$0]) },
        ) {
            self.init(
                fetch: { try await operations.exportDiagnostics($0) },
                chooseDestination: chooseDestination,
                write: write,
                errorCopy: { operations.errorCopy($0).message },
                reveal: reveal,
            )
        }

        public var isWorking: Bool {
            phase == .working
        }

        /// The sheet's Export button. The task is kept so that `abandon` can call it off; a second press joins the first.
        @discardableResult public func start() -> Task<Void, Never> {
            if let running {
                return running
            }
            let task = Task {
                await export()
                running = nil
            }
            running = task
            return task
        }

        /// The sheet was dismissed: an export that has not begun to write asks for no destination and writes nothing.
        public func abandon() {
            running?.cancel()
        }

        /// One export. A second call while one runs is ignored. Cancelling the calling task stops it before the write.
        public func export(at date: Date = Date()) async {
            guard !isWorking, !Task.isCancelled else { return }
            phase = .working
            savedURL = nil
            savedWithMissingDetails = false
            let archive: Data
            do { archive = try await fetch(includeLogs) } catch {
                phase = Task.isCancelled ? .cancelled : .failed(copy(error)); return
            }
            guard !Task.isCancelled, let url = await chooseDestination(MacDiagnosticsFile.suggestedName(at: date)),
                  !Task.isCancelled
            else {
                phase = .cancelled; return
            }
            // File I/O (including fsync) runs off the main actor so the window stays responsive.
            let write = write
            isWriting = true
            defer { isWriting = false }
            do {
                let partial = try await Task.detached {
                    try write(archive, url)
                    return MacDiagnosticsFile.isPartial(archive)
                }.value
                savedURL = url
                savedWithMissingDetails = partial
                phase = .saved
            } catch {
                phase = .failed(MacStrings.theDiagnosticsCouldNotBeSaved)
            }
        }

        /// Shows the saved archive in Finder. Nothing is uploaded or attached: the user attaches the file to a report.
        public func revealInFinder() {
            guard phase == .saved, let savedURL else { return }
            reveal(savedURL)
        }

        public func reset() {
            if !isWorking {
                phase = .idle
            }
        }
    }

    /// Writing the archive: 0600 from creation in the destination folder, then an atomic replace; a failure unlinks the
    /// temporary file, so no partial file remains.
    public nonisolated enum MacDiagnosticsFile {
        public struct WriteFailure: Error {}

        public static func write(_ data: Data, to url: URL) throws {
            guard url.isFileURL else { throw WriteFailure() }
            let temporary = url.deletingLastPathComponent().appendingPathComponent(".wgex-\(UUID().uuidString)")
            let descriptor = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
            guard descriptor >= 0 else { throw WriteFailure() }
            var renamed = false
            defer {
                close(descriptor); if !renamed {
                    unlink(temporary.path)
                }
            }
            guard fchmod(descriptor, mode_t(0o600)) == 0 else { throw WriteFailure() }
            try data.withUnsafeBytes { raw in
                var offset = 0
                while offset < raw.count {
                    let count = Darwin.write(descriptor, raw.baseAddress?.advanced(by: offset), raw.count - offset)
                    if count < 0, errno == EINTR {
                        continue
                    }
                    guard count > 0 else { throw WriteFailure() }
                    offset += count
                }
            }
            guard fsync(descriptor) == 0, rename(temporary.path, url.path) == 0 else { throw WriteFailure() }
            renamed = true
        }

        /// Reads `partial` from the archive's own manifest (a stored ZIP, so the entry is plain JSON). An archive that cannot
        /// be read this way is reported as complete only when it has no readable manifest to say otherwise.
        public static func isPartial(_ archive: Data) -> Bool {
            archive.withUnsafeBytes { bytes in
                func read(_ offset: Int, _ count: Int) -> Int? {
                    guard offset >= 0, offset + count <= bytes.count else { return nil }
                    return (0 ..< count).reduce(0) { $0 | Int(bytes[offset + $1]) << ($1 * 8) }
                }
                var cursor = 0
                while read(cursor, 4) == 0x0403_4B50, let size = read(cursor + 18, 4), let nameCount = read(cursor + 26, 2),
                      let extra = read(cursor + 28, 2)
                {
                    let start = cursor + 30 + nameCount + extra
                    guard start + size <= bytes.count else { return false }
                    if bytes[cursor + 30 ..< cursor + 30 + nameCount].elementsEqual("manifest.json".utf8) {
                        let object = try? JSONSerialization.jsonObject(with: Data(bytes[start ..< start + size]))
                        return (object as? [String: Any])?["partial"] as? Bool ?? false
                    }
                    cursor = start + size
                }
                return false
            }
        }

        /// Default save-panel name with a UTC stamp.
        public static func suggestedName(at date: Date) -> String {
            let stamp = date.formatted(
                Date.ISO8601FormatStyle(timeZone: .gmt).year().month().day().dateSeparator(.dash)
                    .time(includingFractionalSeconds: false).timeSeparator(.omitted),
            )
            return MacStrings.diagnosticsFilename(stamp)
        }
    }
#endif
