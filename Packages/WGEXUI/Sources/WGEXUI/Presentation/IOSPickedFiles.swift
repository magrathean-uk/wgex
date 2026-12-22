// SPDX-License-Identifier: MIT
import Foundation

/// What the Add sheet asks after the last review of picked or dropped files has been added: the files are offered for deletion,
/// because an export from the official app holds every private key in plain text. Names only, never a path or contents.
public nonisolated struct IOSPickedFileOffer: Equatable, Sendable {
    /// Files that were fully added and may be deleted now.
    public var names: [String]
    /// Files that are not offered, with why, so the person is told to deal with them in Files.
    public var notices: [String]
    /// A deletion was refused (no permission to remove the file); the file stays and the hint says where to delete it.
    public var failed: Bool

    public init(names: [String], notices: [String] = [], failed: Bool = false) {
        self.names = names; self.notices = notices; self.failed = failed
    }

    public var offersDeletion: Bool { !names.isEmpty }
}

/// Words of the deletion offer; the Mac's Move to Trash wording family, for a platform whose Files app may have no Trash.
public nonisolated extension PlatformStrings {
    static let pickedFileTitle = "Tunnels added"
    static let pickedFileKeep = "Keep File"
    static let pickedFilesKeep = "Keep Files"
    static let pickedFileDelete = "Delete File"
    static let pickedFilesDelete = "Delete Files"
    static let pickedFileDone = "Done"
    static let pickedFileNotRemoved = "WGEX is not allowed to remove it. It still holds private keys in plain text. Delete it in Files."

    static func pickedFileBody(_ names: [String]) -> String {
        names.count == 1
            ? "“\(names[0])” still holds private keys as plain text. You can delete it."
            : "These files still hold private keys as plain text: \(names.map { "“\($0)”" }.joined(separator: ", ")). You can delete them."
    }

    static func pickedFileNotOffered(_ name: String) -> String {
        "“\(name)” is not offered for deletion because it holds more than the tunnels WGEX added. It still holds private keys as plain text. Delete it in Files when you are done."
    }
}
