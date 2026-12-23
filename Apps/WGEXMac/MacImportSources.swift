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

        /// The file a path leads to (links followed): device, inode, size and modification time. Refuses anything that is not a
        /// regular file, without opening it.
        public static func identity(of url: URL) throws -> ImportFileIdentity {
            let info = try BoundedFile.status(of: url)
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
