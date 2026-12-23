// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXAppComposition
import WGEXCore
import WGEXProfileStore
import WGEXUI

internal extension AppModel {
    /// Revision recorded for the shipped WireGuard engine: the build's `WGEXEngineRevision` Info key (written from
    /// the wireguard-go pin in `Engine/go/go.mod`), or an explicit "not recorded" when a build has none.
    var engineVersion: String {
        Self.engineVersion(info: Bundle.main.infoDictionary)
    }

    /// The bundled third-party notices (About > Acknowledgements), read once.
    static let bundledAcknowledgements = AcknowledgementsText.load()
    var acknowledgements: String? {
        Self.bundledAcknowledgements
    }

    /// True while the stored tunnels cannot be read; the shell shows a locked state instead of setup or an empty list.
    var storeLocked: Bool {
        profilesUnavailable != nil
    }

    static let engineRevisionKey = "WGEXEngineRevision"
    static let engineRevisionMissing = "Not recorded in this build"

    static func engineVersion(info: [String: Any]?) -> String {
        let recorded = (info?[engineRevisionKey] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let recorded, !recorded.isEmpty { return recorded }
        return engineRevisionMissing
    }

    /// One tunnel's keys for the page-level export; the caller has already confirmed, and nothing is kept here.
    func exportModel(for profile: TunnelProfile) async throws -> ExportModel {
        guard !isBusy else { throw ExportError.fileWriteFailed }
        let packed = try await secretComposition.load(profile)
        return ExportModel(profile: profile, secrets: packed)
    }

    /// Keys are loaded one tunnel at a time, only on the explicit export action, and never stored in view state.
    func exportArchive() async throws -> URL {
        guard !isBusy else { throw TunnelArchive.Failure.writeFailed }
        let snapshot = profiles
        IOSExportFolders.reclaimStale(in: FileManager.default.temporaryDirectory)
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(IOSExportFolders.prefix)\(UUID().uuidString)")
        do {
            try FileManager.default.createDirectory(
                at: directory, withIntermediateDirectories: false,
                // Files made in the folder take its protection: once closed, the archive is unreadable while the device is locked.
                attributes: [.posixPermissions: 0o700, .protectionKey: FileProtectionType.completeUnlessOpen],
            )
            return try await TunnelArchive
                .write(names: snapshot.map(\.name), to: directory.appendingPathComponent(MacStrings.exportAllFilename)) { index in
                    let packed = try await self.secretComposition.load(snapshot[index])
                    let export = ExportModel(profile: snapshot[index], secrets: packed)
                    export.request(.file)
                    export.confirm()
                    return try export.confirmedFileText()
                }
        } catch {
            try? FileManager.default.removeItem(at: directory)
            throw error
        }
    }
}
