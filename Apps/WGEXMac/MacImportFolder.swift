// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXProfileStore
    import WGEXUI

    /// A folder chosen in the open panel or dropped on the window: the `.conf` and `.zip` files directly inside it, read like
    /// an archive's entries. No recursion and nothing followed: a folder's entries are read as plain files only (never as
    /// folders), each opened with no-follow flags relative to the chosen folder and checked on the open descriptor. The limits
    /// are an archive's: at most 1,024 files, none of a `.conf` over 256 KiB, and no more than an archive's total in all.
    public nonisolated enum MacImportFolder {
        /// The limit a refused folder went over, so the message names the one that was hit.
        public enum Limit: Equatable, Sendable {
            /// More entries to look through than WGEX examines (hidden ones count).
            case entries
            /// More `.conf` and `.zip` files than an archive holds.
            case files
            /// A `.conf` over the entry limit, or a `.zip` over the archive limit.
            case fileSize
            /// More bytes than an archive's total.
            case total
        }

        public enum Failure: Error, Equatable, Sendable {
            /// Nothing directly inside it is a `.conf` or `.zip` file (or it is empty).
            case nothingImportable
            case tooLarge(Limit)
            case unreadable
        }

        /// Why one entry was not read once its turn came.
        public enum EntryFailure: Error, Equatable, Sendable {
            /// Not an ordinary file directly inside the chosen folder any more (or never): a link, a directory or bundle, a FIFO or
            /// device, a file replaced since the listing, or a folder that is no longer the chosen one.
            case notOrdinaryFile
            case tooLarge
            case unreadable
        }

        public struct Contents: Equatable, Sendable {
            /// The chosen folder as listed (its real path, its device and inode).
            public var folder: ImportFolderRef
            /// The files to read, in name order, each inside `folder`.
            public var files: [URL]
            /// Names of ordinary files that are neither `.conf` nor `.zip`; they are listed as not read.
            public var others: [String]
            /// Names of entries that are not ordinary files (links, folders, bundles, devices); listed as not read, never opened.
            public var notOrdinary: [String]
        }

        /// Entries looked at before the folder is refused as too large; a folder of a million names is not read to the end.
        /// Hidden entries count.
        public static let maximumExamined = 16 * ZipArchiveReader.maximumEntries

        public static func isFolder(_ url: URL) -> Bool {
            (try? url.resolvingSymlinksInPath().resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true
        }

        public static func read(_ chosen: URL) throws(Failure) -> Contents {
            guard let real = realPath(chosen.path), let node = try? nodeIdentity(path: real) else { throw .unreadable }
            let folder = URL(fileURLWithPath: real, isDirectory: true)
            let keys: [URLResourceKey] = [.isRegularFileKey, .fileSizeKey]
            guard let entries = FileManager.default.enumerator(
                at: folder, includingPropertiesForKeys: keys, options: [.skipsSubdirectoryDescendants],
            ) else { throw .unreadable }
            var files: [(URL, Int)] = []
            var others: [String] = []
            var notOrdinary: [String] = []
            var examined = 0
            for case let url as URL in entries {
                examined += 1
                guard examined <= maximumExamined else { throw .tooLarge(.entries) }
                let name = url.lastPathComponent
                guard !name.hasPrefix(".") else { continue }
                // A link is not an ordinary file: resource values describe the link itself, not what it leads to.
                guard let values = try? url.resourceValues(forKeys: Set(keys)), values.isRegularFile == true else {
                    notOrdinary.append(name); continue
                }
                switch url.pathExtension.lowercased() {
                case "conf", "zip": files.append((url, values.fileSize ?? .max))
                default: others.append(name)
                }
            }
            guard !files.isEmpty else { throw .nothingImportable }
            try checkLimits(files)
            func ordered(_ names: [String]) -> [String] { names.sorted { $0.localizedStandardCompare($1) == .orderedAscending } }
            return Contents(
                folder: ImportFolderRef(path: folder, device: node.device, inode: node.inode),
                files: files.map(\.0).sorted { $0.lastPathComponent.localizedStandardCompare($1.lastPathComponent) == .orderedAscending },
                others: ordered(others), notOrdinary: ordered(notOrdinary),
            )
        }

        private static func checkLimits(_ files: [(URL, Int)]) throws(Failure) {
            guard files.count <= ZipArchiveReader.maximumEntries else { throw .tooLarge(.files) }
            var total = 0
            for (url, size) in files {
                let limit = url.pathExtension.lowercased() == "zip" ? ZipArchiveReader.maximumBytes : ZipArchiveReader.maximumEntryBytes
                guard size <= limit else { throw .tooLarge(.fileSize) }
                guard size <= ZipArchiveReader.maximumBytes - total else { throw .tooLarge(.total) }
                total += size
            }
        }

        /// Reads one listed file, and nothing else: the chosen folder is opened again and must still be the one that was listed,
        /// then the file is opened inside it without following a link and without blocking, and the open descriptor must be an
        /// ordinary file. More than `limit` bytes is `tooLarge`. Also returns the file's identity, for the Trash question.
        public static func readEntry(
            _ file: URL,
            in folder: ImportFolderRef,
            limit: Int,
        ) throws(EntryFailure) -> (ImportFileIdentity, Data) {
            let descriptor = try openEntry(file, in: folder)
            defer { close(descriptor) }
            let identity = try ordinaryIdentity(descriptor)
            guard identity.size <= limit else { throw .tooLarge }
            return try (identity, readExactly(descriptor, size: identity.size))
        }

        /// The `size` bytes the descriptor's file had when it was inspected. A file that has grown or shrunk since is `unreadable`;
        /// the buffer is wiped when it fails.
        private static func readExactly(_ descriptor: Int32, size: Int) throws(EntryFailure) -> Data {
            var data = Data(count: size + 1)
            var filled = 0
            while filled < data.count {
                let wanted = data.count - filled
                let count = data.withUnsafeMutableBytes { buffer -> Int in
                    guard let base = buffer.baseAddress else { return -1 }
                    return Darwin.read(descriptor, base + filled, wanted)
                }
                if count < 0, errno == EINTR { continue }
                guard count >= 0 else { data.resetBytes(in: 0 ..< data.count); throw .unreadable }
                if count == 0 { break }
                filled += count
            }
            guard filled == size else { data.resetBytes(in: 0 ..< data.count); throw .unreadable }
            data.removeSubrange(filled...)
            return data
        }

        /// What `readEntry` would see now, without reading: used again when the person answers the Trash question, so only the
        /// exact file that was read is ever moved.
        public static func identity(of file: URL, in folder: ImportFolderRef) throws(EntryFailure) -> ImportFileIdentity {
            let descriptor = try openEntry(file, in: folder)
            defer { close(descriptor) }
            return try ordinaryIdentity(descriptor)
        }

        // MARK: Descriptors

        private static func openEntry(_ file: URL, in folder: ImportFolderRef) throws(EntryFailure) -> Int32 {
            let name = file.lastPathComponent
            guard !name.isEmpty, !name.contains("/"), name != ".", name != ".." else { throw .notOrdinaryFile }
            // The chosen folder as listed: its real path holds no link, and it must still be the same directory.
            let directory = open(folder.path.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard directory >= 0 else { throw .notOrdinaryFile }
            defer { close(directory) }
            var info = stat()
            guard fstat(directory, &info) == 0, Int(info.st_dev) == folder.device, UInt64(info.st_ino) == folder.inode
            else { throw .notOrdinaryFile }
            let descriptor = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)
            guard descriptor >= 0 else { throw errno == ENOENT ? .unreadable : .notOrdinaryFile }
            return descriptor
        }

        private static func ordinaryIdentity(_ descriptor: Int32) throws(EntryFailure) -> ImportFileIdentity {
            var info = stat()
            guard fstat(descriptor, &info) == 0 else { throw .unreadable }
            guard info.st_mode & S_IFMT == S_IFREG else { throw .notOrdinaryFile }
            return ImportFileIdentity(
                device: Int(info.st_dev), inode: UInt64(info.st_ino), size: Int(info.st_size),
                seconds: Int(info.st_mtimespec.tv_sec), nanoseconds: Int(info.st_mtimespec.tv_nsec),
            )
        }

        private static func nodeIdentity(path: String) throws -> (device: Int, inode: UInt64) {
            let descriptor = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard descriptor >= 0 else { throw CocoaError(.fileReadUnknown) }
            defer { close(descriptor) }
            var info = stat()
            guard fstat(descriptor, &info) == 0 else { throw CocoaError(.fileReadUnknown) }
            return (Int(info.st_dev), UInt64(info.st_ino))
        }

        private static func realPath(_ path: String) -> String? {
            guard let resolved = realpath(path, nil) else { return nil }
            defer { free(resolved) }
            return String(cString: resolved)
        }
    }
#endif
