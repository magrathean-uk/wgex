// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXProfileStore
    import WGEXUI

    /// Bounded, in-memory source decoding. Archives are never extracted to disk.
    public nonisolated enum MacImportSources {
        public static let maximumBytes = ZipArchiveReader.maximumBytes
        /// A plain `.conf` is read up to the parser's own limit (256 KiB); more is refused before it is parsed.
        public static let maximumConfBytes = ZipArchiveReader.maximumEntryBytes
        /// Shared, payload-free failures for file and archive sources.
        public typealias Failure = ZipArchiveReader.Failure

        /// Reads at most `limit` bytes of a file and throws `tooLarge` if there is more, whatever its reported size.
        public static func readBounded(_ url: URL, limit: Int) throws -> Data {
            // A regular file, by its size, before any open: a FIFO or device would block or never end, and a file
            // already known to be over the limit is refused without reading a byte.
            guard try identity(of: url).size <= limit else { throw Failure.tooLarge }
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            let data = try handle.read(upToCount: limit + 1) ?? Data()
            guard data.count <= limit else { throw Failure.tooLarge }
            return data
        }

        /// The file a path leads to (links followed): device, inode, size and modification time. Refuses anything that is not a
        /// regular file, without opening it.
        public static func identity(of url: URL) throws -> ImportFileIdentity {
            var info = stat()
            let status: Int32 = url.withUnsafeFileSystemRepresentation { path in
                guard let path else { return -1 }
                return stat(path, &info)
            }
            guard status == 0 else {
                throw CocoaError(errno == ENOENT ? .fileReadNoSuchFile : .fileReadUnknown)
            }
            guard info.st_mode & S_IFMT == S_IFREG else { throw CocoaError(.fileReadUnknown) }
            return ImportFileIdentity(
                device: Int(info.st_dev), inode: UInt64(info.st_ino), size: Int(info.st_size),
                seconds: Int(info.st_mtimespec.tv_sec), nanoseconds: Int(info.st_mtimespec.tv_nsec),
            )
        }

        /// Test seam: when set, every archive scan (including the app's import path) reports its payload accounting here.
        public nonisolated(unsafe) static var accounting: ZipArchiveReader.Accounting?

        /// Streams configuration entries to `visit` one at a time; the caller parses and wipes each payload in place.
        /// Returns how many entries were files other than tunnels, which the scan skipped.
        @discardableResult
        public static func scan(_ data: Data, visit: (String, inout [UInt8]) throws -> Void) throws -> Int {
            try ZipArchiveReader.scan(data, accounting: accounting, visit: visit)
        }

        /// `scan`, returning the archive path of each skipped file so the review can name it.
        public static func scanNamingSkipped(_ data: Data, visit: (String, inout [UInt8]) throws -> Void) throws -> [String] {
            try ZipArchiveReader.scanNamingSkipped(data, accounting: accounting, visit: visit)
        }

        public static func archive(_ data: Data) throws -> [(String, [UInt8])] {
            try ZipArchiveReader.archive(data)
        }
    }
#endif
