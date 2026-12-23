// SPDX-License-Identifier: MIT

#if os(macOS)
    import Darwin
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXUI

    /// A key file is created inside a folder the person chose, and a folder can carry an inheritable access-control entry (a
    /// shared drop folder, for instance). `fchmod(0600)` leaves such an entry on the file, so "0600" would not mean
    /// owner-only. Both writers must leave no entry at all.
    @MainActor
    @Suite("Exported key files carry no inherited access", .timeLimit(.minutes(1)))
    private struct ExportFileAccessTests {
        private func folderWithInheritedEntry() throws -> URL {
            let folder = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(
                "wgex-acl-\(UUID().uuidString)",
                isDirectory: true,
            )
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let chmod = Process()
            chmod.executableURL = URL(fileURLWithPath: "/bin/chmod")
            chmod.arguments = ["+a", "everyone allow read,file_inherit", folder.path]
            try chmod.run(); chmod.waitUntilExit()
            try #require(chmod.terminationStatus == 0)
            return folder
        }

        private func entries(of url: URL) throws -> Bool {
            let descriptor = open(url.path, O_RDONLY | O_NOFOLLOW)
            try #require(descriptor >= 0)
            defer { close(descriptor) }
            return !FileAccessControl.hasNoEntries(descriptor: descriptor)
        }

        @Test
        func `the single-tunnel file and the archive have no access entry and mode 0600`() async throws {
            let folder = try folderWithInheritedEntry()
            defer { try? FileManager.default.removeItem(at: folder) }

            // The probe itself: a plain file made here does inherit the entry, so the test would catch a regression.
            let plain = folder.appendingPathComponent("plain")
            let made = open(plain.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
            try #require(made >= 0)
            close(made)
            #expect(try entries(of: plain))

            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([("Home.conf", RoundTripKit.config(seed: 1))])
            await rig.addAll()
            let profile = try #require(rig.app.shell.profiles.first)
            let model = try await ExportModel(profile: profile, secrets: rig.app.storedSecrets(profile))
            model.request(.file); model.confirm()
            let conf = try model.writeConfirmedFile(to: folder.appendingPathComponent("Home.conf"))
            let archive = try await TunnelArchive.write(names: ["Home"], to: folder.appendingPathComponent("all.zip")) { _ in
                let again = try await ExportModel(profile: profile, secrets: rig.app.storedSecrets(profile))
                again.request(.file); again.confirm()
                return try again.confirmedFileText()
            }
            for file in [conf, archive] {
                #expect(try !entries(of: file), "\(file.lastPathComponent)")
                let mode = try #require(FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int)
                #expect(mode == 0o600)
            }
        }
    }
#endif
