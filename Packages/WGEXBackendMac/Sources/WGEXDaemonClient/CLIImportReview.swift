// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Darwin
import Foundation
import WGEXCore
import WGEXProfileStore

/// One configuration as the review would show it. Fixed words and the parser's fixed messages only: never the file's own
/// text, and no key.
internal struct CLIImportItem: Equatable {
    internal enum Outcome: Equatable {
        /// Would be added under its own name.
        case ready
        /// The name is in use, so a number is added.
        case renamed(String)
        /// Cannot be added as it stands.
        case blocked
    }

    internal var source: String
    internal var name: String
    internal var outcome: Outcome
    internal var errors: [ConfigDiagnostic]
    internal var warnings: [ConfigDiagnostic]
    /// Saved tunnels with the same name or the same private key. The app offers Replace or Add as new for these, unless
    /// `replacementRefused`.
    internal var matches: [ImportEvaluation.Duplicate] = []
    /// Their names, for the printout (a name is only ever shown, never parsed).
    internal var matchNames: [UUID: String] = [:]
    /// The file is unfinished and would replace a complete tunnel, so the app only adds it.
    internal var replacementRefused = false

    internal var isAddable: Bool { outcome != .blocked }
}

internal struct CLIImportReport: Equatable {
    internal var items: [CLIImportItem]

    internal var addable: Int { items.filter(\.isAddable).count }
    internal var blocked: Int { items.count - addable }
}

internal enum CLIImportFailure: String, Error, Equatable {
    case notFound, unreadable, tooLarge, invalidArchive, archiveEntryTooLarge

    internal var message: String {
        switch self {
        case .notFound: "This file could not be opened. It may have been moved or removed."
        case .unreadable: "This file could not be read."
        case .tooLarge: "This file is larger than WGEX reads (256 KiB for a .conf, 256 MiB for an archive)."
        case .invalidArchive: "This is not a valid WireGuard export archive. None of its tunnels were added."
        case .archiveEntryTooLarge:
            "This archive holds more than 1,024 files, a configuration larger than 256 KiB, or more than WGEX reads once expanded. "
                + "None of its tunnels were added."
        }
    }
}

/// Reads a `.conf` or `.zip` with the app's parser, archive reader and limits, and reviews each configuration with the app's
/// review rules (`ImportRules`) against the saved tunnels. It reads only; nothing is saved and no key leaves the parser, which
/// wipes each payload as it parses it.
internal enum CLIImportReader {
    internal static func review(file: URL, existing: [TunnelProfile]) -> Result<CLIImportReport, CLIImportFailure> {
        let isArchive = file.pathExtension.lowercased() == "zip"
        var data: Data
        switch read(file, limit: isArchive ? ZipArchiveReader.maximumBytes : ZipArchiveReader.maximumEntryBytes) {
        case let .success(bytes): data = bytes
        case let .failure(failure): return .failure(failure)
        }
        defer { data.resetBytes(in: 0 ..< data.count) }
        var items: [CLIImportItem] = []
        // Lowercased names taken by the saved tunnels and by earlier entries of this file, as Add All numbers them.
        var taken = Set(existing.map { $0.name.lowercased() })
        func add(_ bytes: inout [UInt8], source: String, name: String) {
            let item = review(&bytes, source: source, name: name, existing: existing, taken: taken)
            switch item.outcome {
            case .ready: taken.insert(item.name.lowercased())
            case let .renamed(unique): taken.insert(unique.lowercased())
            case .blocked: break
            }
            items.append(item)
        }
        if isArchive {
            do {
                // One bad entry refuses the whole archive; entries are staged and published on success.
                try ZipArchiveReader.scan(data) { entry, bytes in add(&bytes, source: entry, name: entry) }
            } catch ZipArchiveReader.Failure.tooLarge { return .failure(.archiveEntryTooLarge) }
            catch { return .failure(.invalidArchive) }
        } else {
            var bytes = Array(data)
            add(&bytes, source: file.lastPathComponent, name: file.deletingPathExtension().lastPathComponent)
        }
        return .success(CLIImportReport(items: items))
    }

    /// Parses one payload in place (wiping it) and applies the review rules. The file is parsed under a stand-in name and the
    /// real one put back, so a name the parser refuses is reported as a name error the user can fix, as the app's review does.
    private static func review(
        _ bytes: inout [UInt8], source: String, name: String, existing: [TunnelProfile], taken: Set<String>,
    ) -> CLIImportItem {
        let parsed: ParsedConfiguration
        do { parsed = try parseWgQuick(&bytes) } catch {
            let issues: [ConfigDiagnostic] = switch error {
            case let .diagnostics(list): list
            case .invalidUTF8: [ConfigDiagnostic(severity: .error, code: .unknownKey, message: UserStrings.notUTF8Text)]
            }
            return CLIImportItem(
                source: source, name: name, outcome: .blocked, errors: issues.filter { $0.severity == .error },
                warnings: issues.filter { $0.severity == .warning },
            )
        }
        var profile = parsed.profile
        let diagnostics = parsed.diagnostics
        profile.name = name
        let evaluation = ImportRules.evaluate(
            profile: profile, name: name, sourceDiagnostics: diagnostics, existing: existing, replacing: nil, admitsDrafts: true,
        )
        let errors = evaluation.diagnostics.filter { $0.severity == .error }
        let warnings = evaluation.diagnostics.filter { $0.severity == .warning }
        guard errors.isEmpty else {
            return CLIImportItem(source: source, name: name, outcome: .blocked, errors: errors, warnings: warnings)
        }
        let unique = ImportRules.uniqueName(name, taken: taken)
        var item = CLIImportItem(
            source: source, name: name, outcome: unique == name ? .ready : .renamed(unique), errors: [], warnings: warnings,
        )
        item.matches = evaluation.duplicates
        item.replacementRefused = evaluation.replacementRefusedUnfinished
        let matched = Set(evaluation.duplicates.map(\.id))
        item.matchNames = Dictionary(uniqueKeysWithValues: existing.filter { matched.contains($0.id) }.map { ($0.id, $0.name) })
        return item
    }

    /// A regular file, by its size and again as read, never more than `limit` bytes.
    private static func read(_ url: URL, limit: Int) -> Result<Data, CLIImportFailure> {
        let descriptor = open(url.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return .failure(errno == ENOENT ? .notFound : .unreadable) }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return .failure(.unreadable) }
        guard Int(info.st_size) <= limit else { return .failure(.tooLarge) }
        guard let data = try? handle.read(upToCount: limit + 1) else { return .failure(.unreadable) }
        return data.count <= limit ? .success(data) : .failure(.tooLarge)
    }
}
