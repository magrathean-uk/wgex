// SPDX-License-Identifier: MIT

import Darwin
import Foundation
import WGEXCore

public enum ProfileStoreError: Error, Sendable, Equatable {
    case notFound, invalidDocument, unsupportedVersion(Int), invalidMigration
    case system(Int32)
}

/// The one field read from a document that does not decode as a whole.
private struct NamedDocument: Decodable {
    struct Profile: Decodable { let name: String }
    let profile: Profile
}

/// Serialises writers within this store instance. Use one instance per container.
/// The operation journal's cross-backend transaction and reconciliation belong to P2-09.
public actor ProfileStore {
    public enum WritePoint: Sendable { case temporaryFileSynced, beforeMigrationReadBack }
    public typealias WriteHook = @Sendable (WritePoint, URL) throws -> Void

    /// Hard bound applied before decoding any profile document.
    public static let maximumProfileBytes = 1_048_576
    private var reportedQuarantine = Set<UUID>()
    private var pendingQuarantine: [UUID] = []

    private let container: URL
    private let migrations: [Migration]
    private let hook: WriteHook?
    /// Whether a document without an address or a peer loads (DEC-088). Only the Mac app's persistence sets it; every other
    /// owner keeps the full `validate()` gate and quarantines such a document as before.
    private let admitsIncomplete: Bool

    public init(
        container: URL, migrations: [Migration] = Migration.standard, writeHook: WriteHook? = nil, admitsIncomplete: Bool = false,
    ) {
        self.container = container; self.migrations = migrations; hook = writeHook; self.admitsIncomplete = admitsIncomplete
    }

    /// Loads each valid profile independently, recording unreadable identities for the quarantine report. No folder is an empty
    /// store; a folder that cannot be looked up or read throws.
    public func list() throws -> [TunnelProfile] {
        let directory = container.appendingPathComponent("profiles", isDirectory: true)
        guard let names = try Self.ifPresent({ try Self.names(in: directory) }) else { return [] }
        reclaimInterruptedWrites(in: directory, names: names)
        let ids = names.filter { $0.hasSuffix(".json") }.compactMap { UUID(uuidString: String($0.dropLast(5))) }
            .sorted { $0.uuidString < $1.uuidString }
        return ids.compactMap { id in
            do { return try load(id) }
            catch {
                if reportedQuarantine.insert(id).inserted {
                    pendingQuarantine.append(id)
                }
                return nil
            }
        }
    }

    /// A write that was killed between creating its temporary file and the rename leaves `.<uuid>.tmp` behind. Such a file
    /// is never a profile (`list` reads only `<uuid>.json`), so it is removed once it is clearly not a write in progress.
    /// Only names this store creates are touched.
    private func reclaimInterruptedWrites(in directory: URL, names: [String], olderThan age: TimeInterval = 600) {
        let keys: Set<URLResourceKey> = [.contentModificationDateKey, .isRegularFileKey]
        for name in names {
            let url = directory.appendingPathComponent(name)
            guard name.hasPrefix("."), name.hasSuffix(".tmp"), name.count == 41,
                  UUID(uuidString: String(name.dropFirst().dropLast(4))) != nil,
                  let values = try? url.resourceValues(forKeys: keys), values.isRegularFile == true,
                  let modified = values.contentModificationDate, Date().timeIntervalSince(modified) > age
            else { continue }
            try? FileManager.default.removeItem(at: url)
        }
    }

    /// Drains newly quarantined identities once per store instance; source files remain available for recovery.
    public func takeQuarantinedProfiles() -> [UUID] {
        defer { pendingQuarantine = [] }
        return pendingQuarantine
    }

    /// The name in a document that `load` refuses, when its text still holds one: the only thing shown of such a tunnel. Cleaned as
    /// every name from outside is, because nothing in the document was validated.
    public func nameOfUnreadable(_ id: UUID) -> String? {
        let file = try? FileHandle(forReadingFrom: profileURL(id))
        defer { try? file?.close() }
        guard let data = try? file?.read(upToCount: Self.maximumProfileBytes + 1), data.count <= Self.maximumProfileBytes,
              let named = try? JSONDecoder().decode(NamedDocument.self, from: data) else { return nil }
        let name = ZipArchiveReader.displayText(named.profile.name).trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? nil : name
    }

    /// Loads and validates a bounded document, migrating only recognised envelope versions.
    public func load(_ id: UUID) throws -> TunnelProfile {
        let url = profileURL(id)
        var document = try readDocument(url)
        guard document.profile.schemaVersion == TunnelProfile.currentSchemaVersion else {
            throw ConfigurationError.unsupportedSchema(document.profile.schemaVersion)
        }
        guard document.profile.id == id else { throw ProfileStoreError.invalidDocument }
        let original = document
        guard (1 ... ProfileDocument.currentSchemaVersion).contains(document.schemaVersion) else {
            throw ProfileStoreError.unsupportedVersion(document.schemaVersion)
        }
        while document.schemaVersion < ProfileDocument.currentSchemaVersion {
            let steps = migrations.filter { $0.fromVersion == document.schemaVersion }
            guard steps.count == 1, let migration = steps.first else { throw ProfileStoreError.invalidMigration }
            document = try migration.apply(document)
        }
        guard document.profile.schemaVersion == TunnelProfile.currentSchemaVersion else {
            throw ProfileStoreError.unsupportedVersion(document.profile.schemaVersion)
        }
        // A tunnel saved by an earlier version may have servers with no AllowedIPs range. It cannot run (every start asks
        // `validate()` or `isComplete`), but it must still load so it can be listed, finished or deleted.
        let issues = admitsIncomplete
            ? document.profile.storageDiagnostics()
            : document.profile.validate().filter { $0.code != .noAllowedIPs }
        guard !issues.contains(where: { $0.severity == .error }) else {
            throw ProfileStoreError.invalidDocument
        }
        if document != original {
            try publishMigrated(document, from: original, to: url)
        }
        return document.profile
    }

    /// Replaces the stored document with its migrated form once that reads back. A write that the system refuses, on a full disk for
    /// one, does not make a tunnel unreadable that was read without fault: while the steps changed only the version, the file stays
    /// as it is and a later load tries again. The same holds for a rewrite over `maximumProfileBytes`, which no later load would
    /// accept: the encoder writes every field, also those an older document leaves out, so the rewrite can outgrow the limit.
    private func publishMigrated(_ document: ProfileDocument, from original: ProfileDocument, to url: URL) throws {
        let data = try document.encoded()
        guard data.count <= Self.maximumProfileBytes else {
            guard document.profile == original.profile else { throw ProfileStoreError.invalidDocument }
            return
        }
        do {
            try atomicWrite(data, to: url) { candidate in
                try self.hook?(.beforeMigrationReadBack, candidate)
                guard try self.readDocument(candidate) == document else { throw ProfileStoreError.invalidDocument }
            }
        } catch ProfileStoreError.system where document.profile == original.profile {
            // The next load migrates it again.
        }
    }

    /// The profile as it can be stored: without its kept original when the encoded document would be over
    /// `maximumProfileBytes`. The original's text is held twice over in the document (hook lines too) and JSON escapes
    /// quotes, backslashes and slashes, so no bound on the text alone is a bound on the document.
    public static func storable(_ profile: TunnelProfile) -> TunnelProfile {
        guard profile.original != nil,
              (try? ProfileDocument(profile: profile).encoded().count) ?? .max > maximumProfileBytes
        else { return profile }
        var result = profile
        result.original = nil
        return result
    }

    /// Writes only a document that `load` accepts by size and by reading: a save that cannot be read back fails here, visibly,
    /// and leaves the existing file as it was.
    public func save(_ profile: TunnelProfile) throws {
        let data = try ProfileDocument(profile: profile).encoded()
        guard data.count <= Self.maximumProfileBytes,
              (try? JSONDecoder().decode(ProfileDocument.self, from: data)) != nil
        else { throw ProfileStoreError.invalidDocument }
        try atomicWrite(data, to: profileURL(profile.id))
    }

    /// Removes only the public document. Secret retirement is ordered separately by P2-09.
    public func delete(_ id: UUID) throws {
        guard try Self.ifPresent({ try FileManager.default.removeItem(at: profileURL(id)) }) != nil else {
            throw ProfileStoreError.notFound
        }
    }

    public func loadSettings() throws -> SettingsDocument {
        let url = container.appendingPathComponent("settings.json")
        guard let data = try Self.ifPresent({ try Data(contentsOf: url) }) else { return SettingsDocument() }
        let document = try JSONDecoder().decode(SettingsDocument.self, from: data)
        guard document.schemaVersion == SettingsDocument.currentSchemaVersion else {
            throw ProfileStoreError.unsupportedVersion(document.schemaVersion)
        }
        return document
    }

    /// `loadSettings` for an owner that must open without its settings. A file that was read but cannot be used (damaged, or written
    /// by a newer version) is set aside and the defaults are returned, with `reset` true. A file that cannot be read still throws.
    public func loadSettingsOrSetAside() throws -> (settings: SettingsDocument, reset: Bool) {
        let url = container.appendingPathComponent("settings.json")
        guard let data = try Self.ifPresent({ try Data(contentsOf: url) }) else { return (SettingsDocument(), false) }
        if let document = try? JSONDecoder().decode(SettingsDocument.self, from: data),
           document.schemaVersion == SettingsDocument.currentSchemaVersion { return (document, false) }
        try Self.setAside(url)
        return (SettingsDocument(), true)
    }

    /// Renames a preferences file this version cannot use to `<name>.unreadable`, over an earlier one: it is kept for recovery and
    /// no longer read.
    public static func setAside(_ url: URL) throws {
        guard rename(url.path, url.appendingPathExtension("unreadable").path) == 0 else { throw ProfileStoreError.system(errno) }
    }

    public func saveSettings(_ settings: SettingsDocument) throws {
        guard settings.schemaVersion == SettingsDocument.currentSchemaVersion else {
            throw ProfileStoreError.unsupportedVersion(settings.schemaVersion)
        }
        try atomicWrite(DocumentCodec.encode(settings), to: container.appendingPathComponent("settings.json"))
    }

    private func readDocument(_ url: URL) throws -> ProfileDocument {
        guard let file = try Self.ifPresent({ try FileHandle(forReadingFrom: url) }) else {
            // Foundation can report a folder in the document's place as a missing file, and a deletion takes "not found" as done.
            var entry = stat()
            guard stat(url.path, &entry) != 0 else { throw ProfileStoreError.system(EISDIR) }
            throw ProfileStoreError.notFound
        }
        defer { try? file.close() }
        let data = try file.read(upToCount: Self.maximumProfileBytes + 1) ?? Data()
        guard data.count <= Self.maximumProfileBytes else { throw ProfileStoreError.invalidDocument }
        let decoded: ProfileDocument
        do { decoded = try JSONDecoder().decode(ProfileDocument.self, from: data) }
        catch { throw ProfileStoreError.invalidDocument }
        return decoded
    }

    /// nil only when the system says that the file or folder is not there. Every other failure is thrown: a path that may not be
    /// looked up right now says nothing about what is stored there, and `fileExists` answers false for both.
    public static func ifPresent<Value>(_ access: () throws -> Value) throws -> Value? {
        do { return try access() }
        catch let error as CocoaError where [.fileNoSuchFile, .fileReadNoSuchFile].contains(error.code) { return nil }
    }

    /// The names in a folder. `contentsOfDirectory(atPath:)` is not used: on macOS it reports a folder that may not be looked up
    /// as one that does not exist, which `ifPresent` would take for an empty store.
    public static func names(in directory: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil).map(\.lastPathComponent)
    }

    private func profileURL(_ id: UUID) -> URL {
        container.appendingPathComponent("profiles", isDirectory: true).appendingPathComponent(id.uuidString + ".json")
    }

    private func atomicWrite(_ data: Data, to destination: URL, validate: ((URL) throws -> Void)? = nil) throws {
        try Self.writeDurably(data, to: destination) { candidate in
            try hook?(.temporaryFileSynced, candidate)
            try validate?(candidate)
        }
    }

    /// Replaces `destination` in one step with bytes that are already on disk: a temporary file beside it is flushed, then
    /// renamed. The write of every document here, and of the Mac app's transaction file. `check` runs before the rename.
    public static func writeDurably(_ data: Data, to destination: URL, check: (URL) throws -> Void = { _ in }) throws {
        let directory = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let candidate = directory.appendingPathComponent(".\(UUID().uuidString).tmp")
        defer { try? FileManager.default.removeItem(at: candidate) }
        let descriptor = open(candidate.path, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR)
        guard descriptor >= 0 else { throw ProfileStoreError.system(errno) }
        do {
            try data.withUnsafeBytes { bytes in
                var offset = 0
                while offset < bytes.count {
                    let count = Darwin.write(descriptor, bytes.baseAddress?.advanced(by: offset), bytes.count - offset)
                    if count < 0, errno == EINTR {
                        continue
                    }
                    guard count > 0 else { throw ProfileStoreError.system(errno) }
                    offset += count
                }
            }
            guard fsync(descriptor) == 0 else { throw ProfileStoreError.system(errno) }
        } catch { close(descriptor); throw error }
        guard close(descriptor) == 0 else { throw ProfileStoreError.system(errno) }
        try check(candidate)
        guard rename(candidate.path, destination.path) == 0 else { throw ProfileStoreError.system(errno) }
    }
}
