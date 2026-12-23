// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import Foundation
    import UniformTypeIdentifiers
    import WGEXCore
    import WGEXProfileStore
    import WGEXUI

    /// The tunnel that stopped an export of every tunnel: its keys could not be read, or its file could not be made.
    private struct UnreadableTunnel: Error {
        fileprivate let name: String
    }

    /// Export of every tunnel into one official-layout .zip. Keys never leave `SecretText` buffers.
    public extension MacAppModel {
        /// Opens the key warning. Nothing is read or written until `confirmExportAll()`.
        func requestExportAll() {
            guard !shell.profiles.isEmpty, !exportAllRunning else { return }
            exportAllOutcome = nil; exportAllConfirming = true
        }

        func cancelExportAll() {
            exportAllConfirming = false
        }

        /// Takes the confirmed warning to the save panel, then writes the archive.
        func confirmExportAll() {
            exportAllConfirming = false
            exportAllChoosingFile = true
            let panel = NSSavePanel()
            panel.nameFieldStringValue = MacStrings.exportAllFilename
            panel.allowedContentTypes = [.zip]
            guard panel.runModal() == .OK, let url = panel.url else {
                exportAllChoosingFile = false; exportAllOutcome = .cancelled
                return
            }
            Task {
                await exportAll(to: url)
                exportAllChoosingFile = false
            }
        }

        /// Writes the archive and reports only fixed copy on failure. Returns whether the file was written.
        @discardableResult
        func exportAll(to url: URL) async -> Bool {
            guard !exportAllRunning else { return false }
            let profiles = shell.profiles.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            exportAllRunning = true; exportAllOutcome = nil
            defer { exportAllRunning = false }
            do {
                try await TunnelArchive.write(names: profiles.map(\.name), to: url) { index in
                    do {
                        // The single-profile export path, so keys are serialised exactly as that flow does.
                        let secrets = try await self.storedSecrets(profiles[index])
                        let model = ExportModel(profile: profiles[index], secrets: secrets)
                        model.request(.file); model.confirm()
                        return try model.confirmedFileText()
                    } catch where !(error is CancellationError) {
                        throw UnreadableTunnel(name: profiles[index].name)
                    }
                }
                // The archive writer appends .zip when the chosen name lacks it.
                let written = url.pathExtension.lowercased() == "zip" ? url : url.appendingPathExtension("zip")
                exportAllOutcome = .archiveSaved(tunnels: profiles.count, name: written.lastPathComponent)
                return true
            } catch {
                // A cancelled export wrote nothing and kept the previous file; it is not a failure to retry.
                exportAllOutcome = error is CancellationError ? .cancelled : .failed(Self.exportAllFailure(error))
                return false
            }
        }

        private static func exportAllFailure(_ error: any Error) -> ExportOutcome.Failure {
            if let tunnel = error as? UnreadableTunnel { return .archiveTunnelUnreadable(name: tunnel.name) }
            return switch error as? TunnelArchive.Failure {
            case .tooManyTunnels: .archiveTooManyTunnels
            case .tooLarge: .archiveTooLarge
            default: .generic
            }
        }
    }
#endif
