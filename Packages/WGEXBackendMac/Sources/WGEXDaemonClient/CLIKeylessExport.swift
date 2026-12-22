// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Darwin
import Foundation

/// Writes the keyless text of `wgex export` to a new file. The file never replaces anything: it is created exclusively, and a
/// link at that name (even a dangling one) counts as taken.
internal enum CLIKeylessExport {
    internal enum Outcome: Equatable {
        case created, exists, folderMissing, failed
    }

    internal static func writeNew(_ text: String, to url: URL) -> Outcome {
        var folder: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.deletingLastPathComponent().path, isDirectory: &folder), folder.boolValue
        else { return .folderMissing }
        let descriptor = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { return errno == EEXIST ? .exists : .failed }
        let bytes = Array(text.utf8)
        var offset = 0
        var ok = true
        while offset < bytes.count {
            let count = bytes[offset...].withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress, $0.count) }
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { ok = false; break }
            offset += count
        }
        ok = ok && fsync(descriptor) == 0
        close(descriptor)
        if !ok { unlink(url.path) }
        return ok ? .created : .failed
    }
}
