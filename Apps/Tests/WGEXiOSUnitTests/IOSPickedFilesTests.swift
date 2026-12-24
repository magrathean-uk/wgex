// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Testing
@testable import WGEX
import WGEXCore
import WGEXUI

#if DEBUG || WGEX_LAB_BUILD
    import WGEXTesting

    /// Files picked or dropped are offered for deletion once their tunnels are added: an export from the official app holds
    /// every private key in plain text.
    @MainActor @Suite(.serialized)
    private struct IOSPickedFilesTests {
        private struct Rig {
            let model: AppModel
            let runner: Task<Void, Never>
            let folder: URL
        }

        private func rig() async throws -> Rig {
            let (model, _, runner) = try await TunnelListSupport.rig([])
            let folder = FileManager.default.temporaryDirectory.appendingPathComponent("picked-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            return Rig(model: model, runner: runner, folder: folder)
        }

        private func file(_ rig: Rig, _ name: String) throws -> URL {
            let url = rig.folder.appendingPathComponent(name)
            try Data(TunnelListSupport.configuration().utf8).write(to: url)
            return url
        }

        private func finish(_ rig: Rig) async {
            try? FileManager.default.removeItem(at: rig.folder)
            await TunnelListSupport.finish(rig.model, rig.runner)
        }

        private func addAll(_ model: AppModel) async {
            while model.review != nil {
                let before = model.pendingReviewCount
                await model.confirmImport()
                if model.pendingReviewCount == before { break }
            }
        }

        @Test
        func `several picked files make one queue and none is offered until the last review was added`() async throws {
            let rig = try await rig()
            let model = rig.model
            try model.importFiles(at: [file(rig, "Home.conf"), file(rig, "Work.conf")])
            #expect(model.pendingReviewCount == 2)
            await model.confirmImport()
            #expect(model.pickedFileOffer == nil, "A review is still waiting")
            await model.confirmImport()
            #expect(model.pickedFileOffer?.names == ["Home.conf", "Work.conf"])
            await finish(rig)
        }

        @Test
        func `Delete File removes the offered files and Keep File leaves them`() async throws {
            let rig = try await rig()
            let model = rig.model
            let kept = try file(rig, "Kept.conf"), gone = try file(rig, "Gone.conf")
            model.importFiles(at: [kept])
            await addAll(model)
            model.keepPickedFiles()
            #expect(model.pickedFileOffer == nil && FileManager.default.fileExists(atPath: kept.path))
            model.importFiles(at: [gone])
            await addAll(model)
            #expect(model.pickedFileOffer?.names == ["Gone.conf"])
            model.deletePickedFiles()
            #expect(model.pickedFileOffer == nil && !FileManager.default.fileExists(atPath: gone.path))
            await finish(rig)
        }

        @Test
        func `a file that cannot be removed stays offered with the hint, and one that changed since it was read is left alone`(
        ) async throws {
            let rig = try await rig()
            let model = rig.model
            let locked = try file(rig, "Locked.conf")
            model.importFiles(at: [locked])
            await addAll(model)
            model.picked.remove = { _ in throw CocoaError(.fileWriteNoPermission) }
            model.deletePickedFiles()
            #expect(model.pickedFileOffer?.failed == true && model.pickedFileOffer?.names == ["Locked.conf"])
            #expect(FileManager.default.fileExists(atPath: locked.path))
            // The person edits it meanwhile: it is no longer what WGEX read, so it is not removed, and it is named.
            try Data("# edited\n".utf8).write(to: locked)
            model.picked.remove = { try FileManager.default.removeItem(at: $0) }
            model.deletePickedFiles()
            #expect(FileManager.default.fileExists(atPath: locked.path))
            #expect(model.pickedFileOffer?.names.isEmpty == true && model.pickedFileOffer?.notices.count == 1)
            await finish(rig)
        }

        @Test
        func `a file whose review was skipped is not offered and is left alone`() async throws {
            let rig = try await rig()
            let model = rig.model
            let skipped = try file(rig, "Skipped.conf"), added = try file(rig, "Added.conf")
            model.importFiles(at: [skipped, added])
            model.skipReview()
            await model.confirmImport()
            #expect(model.pickedFileOffer?.names == ["Added.conf"], "The skipped file was never added, so it is not offered")
            await finish(rig)
        }

        @Test
        func `a picked link is never offered, so neither it nor its target is removed`() async throws {
            let rig = try await rig()
            let model = rig.model
            let target = try file(rig, "Target.conf")
            let link = rig.folder.appendingPathComponent("Link.conf")
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
            model.importFiles(at: [link])
            await addAll(model)
            #expect(model.pickedFileOffer?.names.isEmpty != false)
            model.deletePickedFiles()
            #expect(FileManager.default.fileExists(atPath: target.path) && FileManager.default.fileExists(atPath: link.path))
            await finish(rig)
        }

        @Test
        func `a file that is already gone is said to be gone, not counted as deleted`() async throws {
            let rig = try await rig()
            let model = rig.model
            let url = try file(rig, "Gone.conf")
            model.importFiles(at: [url])
            await addAll(model)
            try FileManager.default.removeItem(at: url)
            model.deletePickedFiles()
            #expect(model.pickedFileOffer?.notices == [PlatformStrings.pickedFileGone("Gone.conf")])
            await finish(rig)
        }

        @Test
        func `a dropped copy is removed after reading and never offered for deletion`() async throws {
            let rig = try await rig()
            let model = rig.model
            let folder = FileManager.default.temporaryDirectory
                .appendingPathComponent(IOSDroppedFile.copyFolderPrefix + UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let copy = folder.appendingPathComponent("Dropped.conf")
            try Data(TunnelListSupport.configuration().utf8).write(to: copy)
            model.importDroppedFiles([IOSDroppedFile(url: copy, isOriginal: false)])
            #expect(!FileManager.default.fileExists(atPath: copy.path))
            await addAll(model)
            #expect(model.pickedFileOffer?.names.isEmpty == true)
            #expect(model.pickedFileOffer?.notices == [PlatformStrings.pickedFileNotOriginal("Dropped.conf")])
            await finish(rig)
        }

        @Test
        func `answering the offer keeps the sheet open while Add and Activate has a result to show`() async throws {
            let rig = try await rig()
            let model = rig.model
            try model.importFiles(at: [file(rig, "Home.conf")])
            await addAll(model)
            model.importOutcome = IOSImportOutcome(
                profileID: UUID(), name: "Home", start: .failed(connection: "Not connected."), previousName: "Old",
            )
            model.keepPickedFiles()
            #expect(!model.closesAfterPickedFiles)
            model.dismissImportOutcome()
            #expect(model.closesAfterPickedFiles)
            await finish(rig)
        }

        @Test
        func `refused and left out files are listed and remembered for the clean-up advice`() async throws {
            let rig = try await rig()
            let model = rig.model
            model.migration = IOSMigrationProgress(existing: [])
            let bad = rig.folder.appendingPathComponent("Broken.conf")
            try Data("not a configuration".utf8).write(to: bad)
            try model.importFiles(at: [bad, file(rig, "Home.conf")])
            #expect(model.importSkipped.map(\.name) == ["Broken"])
            #expect(model.importSkipped.first?.reason == IOSImportMessage.notConfiguration)
            #expect(model.migration?.leftOut == ["Broken"])
            let urls = try (0 ..< IOSImportMessage.maximumFiles + 1).map { try file(rig, "Tunnel\($0).conf") }
            model.importFiles(at: urls)
            let last = "Tunnel\(IOSImportMessage.maximumFiles)"
            #expect(model.importSkipped.map(\.name) == [last])
            #expect(model.migration?.leftOut.contains(last) == true)
            await finish(rig)
        }

        @Test
        func `the launch removes a copy of a dropped file that was never read`() throws {
            let temporary = FileManager.default.temporaryDirectory.appendingPathComponent("reclaim-\(UUID().uuidString)")
            let folder = temporary.appendingPathComponent(IOSDroppedFile.copyFolderPrefix + UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: temporary) }
            IOSExportFolders.reclaimStale(in: temporary, olderThan: -.infinity)
            #expect(!FileManager.default.fileExists(atPath: folder.path))
        }

        @Test
        func `one pick reads no more than the limit of files and says how many it left out`() async throws {
            let rig = try await rig()
            let model = rig.model
            let urls = try (0 ..< IOSImportMessage.maximumFiles + 2).map { try file(rig, "Tunnel\($0).conf") }
            model.importFiles(at: urls)
            #expect(model.pendingReviewCount == IOSImportMessage.maximumFiles)
            #expect(model.operationMessage == IOSImportMessage.leftOut(2))
            await finish(rig)
        }
    }
#endif
