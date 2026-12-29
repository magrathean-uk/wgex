// SPDX-License-Identifier: MIT
import Foundation

/// Fixed, payload-free words for the import review. Never a file's own text, path or values.
public nonisolated enum ImportCopy {
    public static let ready = "Ready to add"
    public static let saving = "Saving…"
    public static let saved = "Added"
    public static let retry = "Choose Add to try again."
    public static let skippedTitle = "Not read"
    public static let none = "None"
    public static let unusedSearchDomains = "Search domains (not used without a DNS server)"
    public static let confFileTooLarge = "This .conf file is larger than 256 KiB, the most WGEX reads."
    public static let archiveTooLarge = "This archive is larger than WGEX reads."
    public static let fileTooLarge = "This file is larger than 256 KiB, the most WGEX reads."
    public static let archiveEntryTooLarge = "This archive holds more than 1,024 files, a configuration larger than 256 KiB, or more than WGEX reads once expanded. None of its tunnels were added."
    public static let notReadWhileSaving = "Not read: a save was in progress. Import it again."
    public static let notAConfFile = "Not a .conf file, so it was not imported."
    public static let unreadable = "This file could not be read."
    public static let invalidArchive = "This is not a valid WireGuard export archive. None of its tunnels were added."
    public static let folderNothing = "Nothing to import: it holds no .conf or .zip files directly inside it. WGEX does not look in subfolders."
    public static let folderTooManyEntries = "This folder holds more than 16,384 items, more than WGEX looks through. None of its tunnels were added."
    public static let folderTooManyFiles = "This folder holds more than 1,024 .conf and .zip files, the most WGEX reads at once. None of its tunnels were added."
    public static let folderFileTooLarge = "This folder holds a .conf file larger than 256 KiB or a .zip file larger than WGEX reads. None of its tunnels were added."
    public static let folderTotalTooLarge = "This folder holds more than WGEX reads in all. None of its tunnels were added."
    public static let notOrdinaryFile = "Not read: this is a link, a folder or another kind of item, not an ordinary file in the folder."
    public static let folderUnreadable = "This folder could not be read."
    public static let notFound = "This file could not be opened. It may have been moved or removed."
    public static let overLimit = "Not read: a review holds at most 1,024 tunnels."
    public static let destinationNew = "New tunnel"
    public static let destinationNumbered = "New tunnel. The name is in use, so a number is added."
    public static let moveToTrash = "Move to Trash"
    public static let trashManyBody = "These files still hold private keys as plain text. The ticked ones will move to the Trash."

    /// The button: as it always was for one offered file, and how many will move when there are several.
    public static func moveToTrash(selected: Int, of offered: Int) -> String {
        offered <= 1 ? moveToTrash : "Move \(selected) \(selected == 1 ? "File" : "Files") to Trash"
    }

    public static let keepFile = "Keep File"
    public static let trashTitle = "Tunnels added"
    public static let trashFailed = "The file could not be moved to the Trash. It still holds private keys in plain text."
    public static let done = "Done"
    public static let busySaving = "Tunnels are being saved. Add this file again once they are added."
    public static let rowDestination = "Destination"
    public static let rowPeers = "Peers"
    public static let details = "Details"
    public static let summaryTitle = "Summary"
    public static let preparing = "Reading files…"
    /// The Mac's review of a file that launched WGEX, until the saved tunnels it is compared with are known.
    public static let readingSavedTunnels = "Reading your saved tunnels…"

    /// One line under the answer screen when files opened meanwhile wait for the choice.
    public static func filesWaiting(_ count: Int) -> String {
        count == 1 ? "1 more file will be read after you choose." : "\(count) more files will be read after you choose."
    }

    public static func destinationNamed(_ name: String) -> String {
        "New tunnel. The name is in use, so it is added as “\(name)”."
    }

    /// Several-tunnels list on the Mac: a review that starts unticked, and one that an earlier review gets in the way of.
    public static let keyAlreadySaved = "A saved tunnel already has this key. Open Details to replace it, or tick this one to keep both."
    public static let alreadyReplaced = "Another tunnel in this list already replaces it, so this one is added as a new tunnel."
    public static func sameKeyInList(_ name: String) -> String {
        "“\(name)” in this list has the same key. Using one key twice can interrupt both tunnels."
    }

    /// Several-tunnels list on the Mac: `count` configurations have errors, and whether others can still be added.
    public static func cannotBeAdded(_ count: Int, othersCan: Bool) -> String {
        guard othersCan else { return "None of these tunnels can be added. Cancel, then choose corrected .conf files." }
        return count == 1
            ? "1 tunnel cannot be added. Add the others now and import a corrected file later."
            : "\(count) tunnels cannot be added. Add the others now and import corrected files later."
    }

    public static func destinationReplaces(_ name: String) -> String { "Replaces “\(name)”" }
    public static func servers(_ count: Int) -> String { count == 1 ? "1 server" : "\(count) servers" }
    public static func reading(_ done: Int, of total: Int) -> String { "Reading file \(done) of \(total)" }
    public static func trashBody(_ name: String) -> String {
        "“\(name)” still holds private keys as plain text. You can move it to the Trash."
    }

    public static func notOfferedLink(_ target: String, link: String) -> String {
        "“\(target)”, reached through the link “\(link)”, still holds private keys as plain text. WGEX does not offer a link for the Trash: moving it would leave “\(target)” where it is. Move “\(target)” yourself if you want it gone."
    }

    public static func notOfferedOtherFiles(_ name: String, count: Int) -> String {
        let files = count == 1 ? "1 other file" : "\(count) other files"
        return "“\(name)” also holds \(files) that WGEX did not import, so it is not offered for the Trash."
    }

    public static func notOfferedReplaced(_ name: String) -> String {
        "A tunnel from “\(name)” was replaced by a later import, so the file holds the only copy of that configuration. It is not offered for the Trash."
    }

    public static func notOfferedKeyHook(_ name: String) -> String {
        "“\(name)” had a command removed because it held key material, and WGEX did not import that command. The file still holds it, so it is not offered for the Trash."
    }

    public static func notMovedChanged(_ name: String) -> String {
        "“\(name)” changed after WGEX read it, so it was not moved to the Trash."
    }

    public static func totals(ready: Int, blocked: Int, skipped: Int, added: Int) -> String {
        var parts = ["\(ready) ready to add"]
        if blocked > 0 { parts.append("\(blocked) cannot be added") }
        if skipped > 0 { parts.append("\(skipped) not read") }
        if added > 0 { parts.append("\(added) added") }
        return parts.joined(separator: ", ")
    }

    public static func addedNames(_ names: [String]) -> String {
        let shown = names.prefix(5).joined(separator: ", ")
        return names.count > 5 ? "Already added: \(shown) and \(names.count - 5) more." : "Already added: \(shown)."
    }
}

/// A submitted item that produced no review, with the reason. Names a file or archive, never its contents.
public struct ImportSkipped: Identifiable, Equatable, Sendable {
    public let id = UUID()
    public let name: String
    public let reason: String
    public init(name: String, reason: String) {
        self.name = name; self.reason = reason
    }

    /// The most files of one archive that are listed by name.
    public static let maximumListed = 50

    /// The text of one row: the name and its reason, or the closing "and N more" row on its own.
    public var line: String {
        reason.isEmpty ? name : "\(name): \(reason)"
    }

    /// The files of one archive that were not read, at most `maximumListed` of them, then one row "and N more": a hostile archive
    /// holds a thousand names and the sheet lists them all at once. Names are already clean (`ZipArchiveReader.displayText`).
    public static func listing(_ entries: [String], archive: String?, reason: String) -> [ImportSkipped] {
        var rows = entries.prefix(maximumListed).map { entry in
            ImportSkipped(name: archive.map { "\($0) › \(entry)" } ?? entry, reason: reason)
        }
        if entries.count > maximumListed { rows.append(ImportSkipped(name: "and \(entries.count - maximumListed) more", reason: "")) }
        return rows
    }
}

/// Which file a source was when it was read: device, inode, size and modification time. Compared again before the file
/// is moved to the Trash, so a file rewritten in between is never moved.
public nonisolated struct ImportFileIdentity: Equatable, Sendable {
    public let device: Int, inode: UInt64, size: Int, seconds: Int, nanoseconds: Int
    public init(device: Int, inode: UInt64, size: Int, seconds: Int, nanoseconds: Int) {
        self.device = device; self.inode = inode; self.size = size; self.seconds = seconds; self.nanoseconds = nanoseconds
    }
}

/// A folder as it was listed: its real path, and the device and inode of the directory. A file of that folder is only read or
/// moved while the folder is still that directory.
public nonisolated struct ImportFolderRef: Equatable, Sendable {
    public let path: URL
    public let device: Int, inode: UInt64
    public init(path: URL, device: Int, inode: UInt64) {
        self.path = path; self.device = device; self.inode = inode
    }

    public var name: String { path.lastPathComponent }
}

/// One item of the import queue: a file or folder the person submitted, or a file listed from a folder (`folder` set), which
/// is read as a plain file inside that folder and nothing else.
public nonisolated struct ImportQueued: Equatable, Sendable {
    public var url: URL
    public var folder: ImportFolderRef?
    public init(url: URL, folder: ImportFolderRef? = nil) {
        self.url = url; self.folder = folder
    }
}

/// A file the user chose or dropped. Once every tunnel from it is added, it can be offered for the Trash.
public struct ImportSourceFile: Identifiable, Equatable, Sendable {
    public let id = UUID()
    public let url: URL
    /// Reviews created from the file, and how many have been saved.
    public var expected = 0
    public var added = 0
    /// Files in an archive that were neither tunnels nor directories; they were not imported.
    public var otherEntries = 0
    /// A tunnel saved from this file was later overwritten by another import, so the file holds its only copy.
    public var replaced = false
    /// A review from this file had a hook removed because it held key material; the file still holds that text.
    public var removedKeyMaterial = false
    /// The submitted path is a symbolic link; `resolved` is the file it leads to.
    public var isLink = false
    public var resolved: URL?
    /// The file as it was when read; nil when it could not be inspected.
    public var identity: ImportFileIdentity?
    /// Set for a file listed from a chosen folder: it is moved only if it is still that exact file in that folder.
    public var folder: ImportFolderRef?
    /// The name as shown (cleaned of control and direction characters) when it is not the raw file name.
    public var displayName: String?
    public init(url: URL) {
        self.url = url
    }

    public var name: String { displayName ?? url.lastPathComponent }
    public var fullyAdded: Bool { expected > 0 && added == expected }
    /// Only a plain file whose every byte was imported and whose configurations are all still in the app.
    public var offerable: Bool { fullyAdded && otherEntries == 0 && !replaced && !removedKeyMaterial && !isLink && identity != nil }
}

/// Everything one open Add sheet knows beyond its reviews: items that were not read, what was already added, the files
/// behind the reviews and the state of the current preparation. It holds no keys.
public struct ImportSession {
    public var skipped: [ImportSkipped] = []
    public var addedNames: [String] = []
    public var sources: [ImportSourceFile] = []
    /// Files whose tunnels were all added and which the user may now move to the Trash. Empty once answered.
    public var trashOffers: [ImportSourceFile] = []
    public var trashFailed = false
    /// Offered files the person unticked on the answer screen (several files only): they stay where they are.
    public var trashKept: Set<UUID> = []
    /// Why a fully added file is not offered for the Trash, or why an offered one was not moved. Fixed copy only.
    public var notices: [String] = []
    /// The source each saved tunnel came from, so a later import that overwrites it can be noticed.
    public var savedFrom: [UUID: UUID] = [:]
    /// Files not read yet, in submission order. The running preparation takes from here, so a newer drop joins it.
    /// A slice, so that taking the first item does not shift the rest; it is emptied when the preparation ends.
    public var queue: ArraySlice<ImportQueued> = []
    /// Files read so far and files submitted, while a preparation is running.
    public var progress: (done: Int, total: Int)?
    /// Bumped whenever a preparation starts or the session is cleared, so a stale preparation cannot publish.
    public var request = 0
    public var task: Task<Void, Never>?

    public init() {}

    public var isPreparing: Bool { progress != nil }
    /// The answer screen (Move to Trash, Keep File or Done) is showing.
    public var showsTrashScreen: Bool { !trashOffers.isEmpty || !notices.isEmpty }
}
