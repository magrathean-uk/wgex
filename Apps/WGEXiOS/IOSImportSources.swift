// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXProfileStore
import WGEXUI

/// Bounded, in-memory source decoding for the iOS add menu. Archives are never extracted to disk.
internal nonisolated enum IOSImportSources {
    /// Largest accepted file or archive: the archive reader's own bound (DEC-010).
    internal static let maximumBytes = ZipArchiveReader.maximumBytes
    /// A single configuration (a plain `.conf`, a QR payload or a pasted text) is capped at the parser's byte limit.
    internal static let maximumConfigurationBytes = ZipArchiveReader.maximumEntryBytes
    /// Payload-free failures shared with the archive reader.
    internal typealias Failure = ZipArchiveReader.Failure

    #if DEBUG || WGEX_LAB_BUILD
        /// Test seam: when set, every archive scan (including the app's import path) reports its payload accounting here.
        internal nonisolated(unsafe) static var accounting: ZipArchiveReader.Accounting?
    #endif

    private static var scanAccounting: ZipArchiveReader.Accounting? {
        #if DEBUG || WGEX_LAB_BUILD
            accounting
        #else
            nil
        #endif
    }

    /// The folder iOS copies a document opened from another app into (Open In, share sheet), inside the app's own container.
    internal static var inboxDirectory: URL? {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first?
            .appendingPathComponent("Inbox", isDirectory: true)
    }

    /// Whether the file is the copy iOS staged in the app container (Open In, the share sheet), which is deleted after reading.
    internal static func isStaged(_ url: URL) -> Bool {
        guard url.isFileURL, let inbox = inboxDirectory?.resolvingSymlinksInPath().pathComponents else { return false }
        let parts = url.resolvingSymlinksInPath().pathComponents
        return parts.count > inbox.count && Array(parts.prefix(inbox.count)) == inbox
    }

    /// What an item is, looked at without following a link: whether it is a symbolic link, and for an ordinary file which one
    /// it is (device, inode, size and modification time). Taken before the file is read, again after it, and again before the
    /// file is deleted, so a link, a swapped or a rewritten file is never removed. Nothing but an ordinary file has an identity.
    internal struct Inspection: Equatable, Sendable {
        internal let isLink: Bool
        internal let identity: ImportFileIdentity?
    }

    /// Looks at the item itself (`lstat`). Throws `.fileReadNoSuchFile` when it is gone and `.fileReadUnknown` when it cannot be
    /// looked at; a link or an item that is not an ordinary file is described, not refused.
    internal static func inspect(_ url: URL) throws -> Inspection {
        let access = url.startAccessingSecurityScopedResource()
        defer {
            if access {
                url.stopAccessingSecurityScopedResource()
            }
        }
        var info = stat()
        let status: Int32 = url.withUnsafeFileSystemRepresentation { path in
            guard let path else { return -1 }
            return lstat(path, &info)
        }
        guard status == 0 else { throw CocoaError(errno == ENOENT ? .fileReadNoSuchFile : .fileReadUnknown) }
        let kind = info.st_mode & S_IFMT
        guard kind == S_IFREG else { return Inspection(isLink: kind == S_IFLNK, identity: nil) }
        return Inspection(isLink: false, identity: ImportFileIdentity(
            device: Int(info.st_dev), inode: UInt64(info.st_ino), size: Int(info.st_size),
            seconds: Int(info.st_mtimespec.tv_sec), nanoseconds: Int(info.st_mtimespec.tv_nsec),
        ))
    }

    #if DEBUG || WGEX_LAB_BUILD
        /// Test seam: runs after a picked file was read and before it is looked at again (a file rewritten meanwhile).
        internal nonisolated(unsafe) static var afterRead: (@Sendable (URL) -> Void)?
    #endif

    internal static func noteRead(_ url: URL) {
        #if DEBUG || WGEX_LAB_BUILD
            afterRead?(url)
        #endif
    }

    /// Removes a copy of a dropped file that WGEX made in its own temporary folder (and that folder). Nothing else is removed.
    internal static func removeDroppedCopy(_ url: URL) {
        guard IOSDroppedFile.isOwnCopy(url) else { return }
        try? FileManager.default.removeItem(at: url.deletingLastPathComponent())
    }

    /// Deletes the copy iOS staged in the app container, whether the import worked or not. Files picked from outside it are left alone.
    internal static func removeStagedCopy(_ url: URL) {
        guard url.isFileURL, let inbox = inboxDirectory?.resolvingSymlinksInPath().pathComponents else { return }
        let file = url.resolvingSymlinksInPath()
        let parts = file.pathComponents
        guard parts.count > inbox.count, Array(parts.prefix(inbox.count)) == inbox else { return }
        try? FileManager.default.removeItem(at: file)
    }

    /// Whether the data starts like a local-file or empty ZIP record, whatever its file name says.
    internal static func isArchive(_ data: Data) -> Bool {
        let head = [UInt8](data.prefix(4))
        return head == [0x50, 0x4B, 0x03, 0x04] || head == [0x50, 0x4B, 0x05, 0x06]
    }

    /// Reads a picked or opened file. The size is checked before any byte is read.
    internal static func load(_ url: URL) throws -> Data {
        let access = url.startAccessingSecurityScopedResource()
        defer {
            if access {
                url.stopAccessingSecurityScopedResource()
            }
        }
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let size = attributes[.size] as? NSNumber, size.intValue <= maximumBytes else { throw Failure.tooLarge }
        return try Data(contentsOf: url)
    }

    /// Streams configuration entries to `visit` one at a time; the caller parses and wipes each payload in place.
    /// Returns the archive path of each file that is not a tunnel, so the review can name what it did not import.
    internal static func scan(_ data: Data, visit: (String, inout [UInt8]) throws -> Void) throws -> [String] {
        try ZipArchiveReader.scanNamingSkipped(data, accounting: scanAccounting, visit: visit)
    }

    /// True when a scanned payload is plausibly a WireGuard configuration (it has an interface section).
    internal static func looksLikeConfiguration(_ bytes: [UInt8]) -> Bool {
        let marker = Array("[interface]".utf8)
        guard bytes.count >= marker.count else { return false }
        func lower(_ byte: UInt8) -> UInt8 {
            (65 ... 90).contains(byte) ? byte + 32 : byte
        }
        for start in 0 ... bytes.count - marker.count {
            var matches = true
            for offset in 0 ..< marker.count where lower(bytes[start + offset]) != marker[offset] {
                matches = false; break
            }
            if matches {
                return true
            }
        }
        return false
    }
}
