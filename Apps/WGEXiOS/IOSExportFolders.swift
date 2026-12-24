// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXUI

/// The temporary folders the archive of all tunnels is made in before it is shared.
internal nonisolated enum IOSExportFolders {
    /// The folder the archive for sharing is made in: `WGEX-export-<uuid>` under the temporary directory.
    internal static let prefix = "WGEX-export-"

    /// Removes export folders an earlier run never discarded (the app was ended while the archive was being prepared or
    /// shared), and copies of dropped files it never read. Each holds private keys, so none is left to wait for the system's
    /// own clean-up. A folder younger than `age` is left alone: another window's share sheet may still be using it. The launch
    /// passes an age that spares none.
    internal static func reclaimStale(in temporary: URL, olderThan age: TimeInterval = 3600) {
        let keys: [URLResourceKey] = [.contentModificationDateKey, .isDirectoryKey]
        guard let entries = try? FileManager.default.contentsOfDirectory(at: temporary, includingPropertiesForKeys: keys) else { return }
        for url in entries {
            let name = url.lastPathComponent
            guard [prefix, IOSDroppedFile.copyFolderPrefix].contains(where: {
                      name.hasPrefix($0) && UUID(uuidString: String(name.dropFirst($0.count))) != nil
                  }),
                  let values = try? url.resourceValues(forKeys: Set(keys)), values.isDirectory == true,
                  let modified = values.contentModificationDate, Date().timeIntervalSince(modified) > age
            else { continue }
            try? FileManager.default.removeItem(at: url)
        }
    }
}
