// SPDX-License-Identifier: MIT
import Foundation

/// What the Add sheet asks after the last review of picked or dropped files has been added: the files are offered for deletion,
/// because an export from the official app holds every private key in plain text. Names only, never a path or contents.
public nonisolated struct IOSPickedFileOffer: Equatable, Sendable {
    /// One file that was fully added and may be deleted now, with the person's choice for it (ticked at first, as on the Mac).
    public struct File: Identifiable, Equatable, Sendable {
        public let id: UUID
        public let name: String
        public var isTicked: Bool

        public init(id: UUID = UUID(), name: String, isTicked: Bool = true) {
            self.id = id; self.name = name; self.isTicked = isTicked
        }
    }

    /// Files that were fully added and may be deleted now.
    public var files: [File]
    public var names: [String] { files.map(\.name) }
    /// Files that are not offered, with why, so the person is told to deal with them in Files.
    public var notices: [String]
    /// A deletion was refused (no permission to remove the file); the file stays and the hint says where to delete it.
    public var failed: Bool

    public init(files: [File], notices: [String] = [], failed: Bool = false) {
        self.files = files; self.notices = notices; self.failed = failed
    }

    public var offersDeletion: Bool { !files.isEmpty }
    /// "Delete Selected" has something to do only while a file is ticked.
    public var hasTicked: Bool { files.contains(where: \.isTicked) }
}

/// Words of the deletion offer; the Mac's Move to Trash wording family, for a platform whose Files app may have no Trash.
public nonisolated extension PlatformStrings {
    static let pickedFileTitle = "Tunnels added"
    static let pickedFileKeep = "Keep File"
    static let pickedFilesKeep = "Keep Files"
    static let pickedFileDelete = "Delete File"
    static let pickedFileDone = "Done"
    static let pickedFilesDeleteSelected = "Delete Selected"
    static let pickedFileNotRemoved = "WGEX is not allowed to remove it. It still holds private keys in plain text. Delete it in Files."

    static let pickedFilesBody = "These files still hold private keys as plain text. The ticked ones will be deleted."

    static func pickedFileBody(_ names: [String]) -> String {
        names.count == 1
            ? "“\(names[0])” still holds private keys as plain text. You can delete it."
            : pickedFilesBody
    }

    /// A link, a copy the system handed over in place of the original, or a file that changed: WGEX cannot be sure that deleting
    /// what it holds removes the person's own file, so it never offers.
    static func pickedFileNotOriginal(_ name: String) -> String {
        "“\(name)” is not offered for deletion because WGEX cannot be sure it is your own file: it may be a link, a copy, or a file that changed while it was read. It still holds private keys as plain text. Delete it in Files."
    }

    static func pickedFileChanged(_ name: String) -> String {
        "“\(name)” changed after WGEX read it, so it was not deleted. It still holds private keys as plain text. Delete it in Files when you are done."
    }

    static func pickedFileGone(_ name: String) -> String {
        "“\(name)” is already gone. Nothing was deleted."
    }

    static func pickedFileNotOffered(_ name: String) -> String {
        "“\(name)” is not offered for deletion because it holds more than the tunnels WGEX added. It still holds private keys as plain text. Delete it in Files when you are done."
    }
}
