// SPDX-License-Identifier: MIT
import Foundation

/// A file that arrived by drag and drop: where it is, and whether it is the person's own file read in place. A drop the system
/// could not open in place arrives as a copy, which WGEX made inside its own temporary folder and removes after reading.
public nonisolated struct IOSDroppedFile: Equatable, Sendable {
    /// The folder, inside the app's temporary directory, that holds a copy WGEX made of a dropped file.
    public static let copyFolderPrefix = "WGEXDrop-"

    public let url: URL
    public let isOriginal: Bool

    public init(url: URL, isOriginal: Bool) {
        self.url = url; self.isOriginal = isOriginal
    }

    /// True for a path inside a copy folder WGEX made; nothing else is ever removed as a drop's copy.
    public static func isOwnCopy(_ url: URL) -> Bool {
        let temporary = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().pathComponents
        let parts = url.resolvingSymlinksInPath().pathComponents
        guard parts.count == temporary.count + 2, Array(parts.prefix(temporary.count)) == temporary else { return false }
        return parts[temporary.count].hasPrefix(copyFolderPrefix)
    }
}
