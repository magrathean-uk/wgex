// SPDX-License-Identifier: MIT
import Darwin
import Foundation

/// Reads a configuration or an archive the person chose, trusting neither its type nor its reported size. Both apps import
/// with it.
public enum BoundedFile {
    /// Reads at most `limit` bytes of a file and throws `tooLarge` if there is more, whatever its reported size.
    public static func read(_ url: URL, limit: Int) throws -> Data {
        // A regular file, by its size, before any open: a FIFO or device would block or never end, and a file
        // already known to be over the limit is refused without reading a byte.
        guard try status(of: url).st_size <= limit else { throw ZipArchiveReader.Failure.tooLarge }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: limit + 1) ?? Data()
        guard data.count <= limit else { throw ZipArchiveReader.Failure.tooLarge }
        return data
    }

    /// The file a path leads to (links followed). Refuses anything that is not a regular file, without opening it.
    public static func status(of url: URL) throws -> stat {
        var info = stat()
        let result: Int32 = url.withUnsafeFileSystemRepresentation { path in
            guard let path else { return -1 }
            return stat(path, &info)
        }
        guard result == 0 else {
            throw CocoaError(errno == ENOENT ? .fileReadNoSuchFile : .fileReadUnknown)
        }
        guard info.st_mode & S_IFMT == S_IFREG else { throw CocoaError(.fileReadUnknown) }
        return info
    }
}
