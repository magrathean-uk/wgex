// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXUI

    /// #13: what Add All saves is exactly what was ticked and valid, what is left out is reported, and nothing is added behind
    /// the person's back. Files, archives and pasted text, with valid and invalid inputs together.
    @MainActor
    @Suite("B7 import round trip", .timeLimit(.minutes(2)))
    private struct RoundTripMacImportTests {
        private let limit = 262_144

        private func names(_ rig: MacRig) -> [String] {
            rig.app.shell.profiles.map(\.name).sorted()
        }

        @Test
        func `valid, invalid, oversized and exact-limit files are accounted for one by one`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let exact = RoundTripKit.padded(RoundTripKit.config(seed: 3, peers: 3), toBytes: limit)
            let over = RoundTripKit.padded(RoundTripKit.config(seed: 4), toBytes: limit + 1)
            let name128 = String(repeating: "é", count: 100) + String(repeating: "x", count: 28)
            let name129 = name128 + "y"
            try rig.importFiles([
                ("Good.conf", RoundTripKit.config(seed: 1)),
                ("Broken.conf", "[Interface]\nPrivateKey = not a key\n"),
                ("Exact.conf", exact),
                ("Over.conf", over),
                ("\(name128).conf", RoundTripKit.config(seed: 5)),
                ("\(name129).conf", RoundTripKit.config(seed: 6)),
            ])
            let reviews = rig.app.importReviews
            #expect(reviews.map(\.name) == ["Good", "Broken", "Exact", name128, name129])
            #expect(reviews.map(\.canImport) == [true, false, true, true, false])
            // The file one byte over the limit is not read at all, and the list says so with fixed words.
            #expect(rig.app.importSession.skipped.map(\.name) == ["Over.conf"])
            #expect(rig.app.importSession.skipped.map(\.reason) == [ImportCopy.confFileTooLarge])
            let reason = try #require(rig.app.importErrorMessage)
            #expect(!reason.contains("Over") && !reason.contains(RoundTripKit.key(4)))
            await rig.addAll()
            #expect(names(rig) == ["Exact", "Good", name128].sorted())
            #expect(rig.app.importSession.addedNames.sorted() == names(rig))
            // Nothing that was refused reached the store, and what was saved reads back after a restart.
            #expect(try await rig.app.profileStore.list().count == 3)
        }

        @Test
        func `two files with the same name are both kept under distinct names`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([("Home.conf", RoundTripKit.config(seed: 1))], folder: "a")
            try rig.importFiles([("Home.conf", RoundTripKit.config(seed: 2))], folder: "b")
            try rig.importFiles([("home.conf", RoundTripKit.config(seed: 3))], folder: "c")
            #expect(rig.app.importReviews.count == 3)
            await rig.addAll()
            #expect(rig.app.shell.profiles.count == 3)
            #expect(Set(rig.app.shell.profiles.map { $0.name.lowercased() }).count == 3, "\(names(rig))")
            #expect(Set(rig.app.shell.profiles.map(\.interface.publicKey)).count == 3)
        }

        /// MacImportNaming.unique shortens the base so the numbered name stays within the 128 character name limit.
        @Test
        func `numbered names fit the limit for every taken suffix`() {
            let limit = ParseLimits.default.maximumNameCharacters
            let name = String(repeating: "x", count: limit)
            var taken = [TunnelProfile(name: name)]
            for _ in 0 ..< 12 {
                let next = MacImportNaming.unique(name, among: taken)
                #expect(next.count <= limit)
                #expect(!taken.contains { $0.name.lowercased() == next.lowercased() })
                taken.append(TunnelProfile(name: next))
            }
            #expect(MacImportNaming.unique("home", among: [TunnelProfile(name: "home")]) == "home 2")
        }

        @Test
        func `a long unicode name that is already taken still saves under a valid name`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let name128 = String(repeating: "é", count: 100) + String(repeating: "x", count: 28)
            try rig.importFiles([("\(name128).conf", RoundTripKit.config(seed: 1))], folder: "a")
            await rig.addAll()
            try rig.importFiles([("\(name128).conf", RoundTripKit.config(seed: 2))], folder: "b")
            await rig.addAll()
            #expect(rig.app.shell.profiles.count == 2)
            #expect(rig.app.shell.profiles.allSatisfy { $0.name.count <= ParseLimits.default.maximumNameCharacters })
        }

        @Test
        func `a key already in the app is a warning on the file, and adding it replaces nothing`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([("Keep.conf", RoundTripKit.config(seed: 1))], folder: "a")
            await rig.addAll()
            let kept = try #require(rig.app.shell.profiles.first)
            try rig.importFiles([("Copy.conf", RoundTripKit.config(seed: 1)), ("Fresh.conf", RoundTripKit.config(seed: 2))], folder: "b")
            let copy = try #require(rig.app.importReviews.first)
            let fresh = try #require(rig.app.importReviews.last)
            // The shared key is reported before anything is saved, as a warning the person can accept; the other file has none.
            #expect(copy.canImport && copy.warnings.contains { $0.code == .keyInUseElsewhere })
            #expect(copy.keyInUseElsewhere && !fresh.keyInUseElsewhere)
            #expect(copy.duplicates.map(\.samePublicKey) == [true])
            await rig.addAll()
            #expect(names(rig) == ["Copy", "Fresh", "Keep"])
            #expect(rig.app.shell.profiles.first { $0.id == kept.id } == kept, "the existing tunnel is untouched")
            #expect(try await rig.app.profileStore.list().count == 3)
        }

        @Test
        func `Add All saves only the ticked tunnels and the unticked one is neither saved nor kept`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([
                ("One.conf", RoundTripKit.config(seed: 1)), ("Two.conf", RoundTripKit.config(seed: 2)),
                ("Three.conf", RoundTripKit.config(seed: 3)),
            ])
            let reviews = rig.app.importReviews
            await rig.addAll(only: [reviews[0], reviews[2]])
            #expect(names(rig) == ["One", "Three"])
            #expect(rig.app.importReviews.isEmpty)
            #expect(!rig.app.importing || rig.app.importSession.showsTrashScreen)
            // The unticked file's tunnel is not in the store, and its file is not offered for the Trash.
            #expect(try await rig.app.profileStore.list().count == 2)
            #expect(rig.app.importSession.trashOffers.allSatisfy { $0.url.lastPathComponent != "Two.conf" })
        }

        @Test
        func `cancelling the review saves nothing and leaves nothing in the session`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let urls = try rig.importFiles([("One.conf", RoundTripKit.config(seed: 1)), ("Two.conf", RoundTripKit.config(seed: 2))])
            #expect(rig.app.importReviews.count == 2)
            rig.app.cancelImport()
            #expect(rig.app.importReviews.isEmpty && !rig.app.importing)
            #expect(rig.app.importSession.sources.isEmpty && rig.app.importSession.skipped.isEmpty)
            #expect(rig.app.importSession.trashOffers.isEmpty && rig.app.importSession.addedNames.isEmpty)
            await rig.addAll()
            #expect(rig.app.shell.profiles.isEmpty)
            #expect(try await rig.app.profileStore.list().isEmpty)
            // The files are exactly as they were.
            for url in urls { #expect(FileManager.default.fileExists(atPath: url.path)) }
        }

        @Test
        func `cancelling while files are being read publishes nothing`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let directory = rig.root.appendingPathComponent("in")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let urls = try (1 ... 20).map { seed -> URL in
                let url = directory.appendingPathComponent("T\(seed).conf")
                try Data(RoundTripKit.config(seed: seed).utf8).write(to: url)
                return url
            }
            let task = rig.app.startImport(urls)
            rig.app.cancelImport()
            await task.value
            #expect(rig.app.importReviews.isEmpty)
            #expect(rig.app.importSession.progress == nil)
            #expect(rig.app.shell.profiles.isEmpty)
        }

        @Test
        func `cancelling after the first file was read leaves nothing and saves nothing`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let directory = rig.root.appendingPathComponent("in")
            let folder = directory.appendingPathComponent("folder", isDirectory: true)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let first = directory.appendingPathComponent("T1.conf")
            try Data(RoundTripKit.config(seed: 1).utf8).write(to: first)
            try Data(RoundTripKit.config(seed: 2).utf8).write(to: folder.appendingPathComponent("T2.conf"))
            let app = rig.app
            var cancelled = false
            app.folderListed = { [weak app] in
                guard let app else { return }
                app.folderListed = nil
                #expect(app.importReviews.count == 1 && app.importSession.queue.count == 1)
                app.cancelImport()
                cancelled = true
            }
            await app.startImport([first, folder]).value
            #expect(cancelled)
            #expect(app.importReviews.isEmpty && app.importSession.sources.isEmpty && app.importSession.queue.isEmpty)
            #expect(app.importSession.progress == nil && app.importSession.task == nil)
            #expect(app.shell.profiles.isEmpty)
            #expect(try await app.profileStore.list().isEmpty)
        }

        @Test
        func `a configuration with no peer and no address is added as a tunnel to finish`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([
                ("Empty.conf", "[Interface]\nPrivateKey = \(RoundTripKit.key(9))\n"),
                ("Real.conf", RoundTripKit.config(seed: 1)),
            ])
            let empty = try #require(rig.app.importReviews.first)
            #expect(empty.canImport && empty.errors.isEmpty && empty.needsFinishing)
            await rig.addAll()
            #expect(names(rig) == ["Empty", "Real"])
            #expect(rig.app.shell.profiles.first { $0.name == "Empty" }?.isComplete == false)
        }

        @Test
        func `pasted text makes a review, and a paste without a configuration says so and adds nothing`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let line = MacStrings.clipboardHoldsNoConfiguration
            let without: [String?] = [nil, "", "hello, nothing to see"]
            // In the Add sheet the line stays in the sheet.
            for text in without {
                rig.app.importing = true
                rig.app.importErrorMessage = nil
                rig.app.importPasted(text)
                #expect(rig.app.importErrorMessage == line)
                #expect(rig.app.shell.operationMessage == nil && rig.app.importReviews.isEmpty)
            }
            rig.app.importing = false
            rig.app.importPasted(RoundTripKit.config(seed: 1, peers: 3, extra: "MTU = 1380\nListenPort = 51999\n"))
            #expect(rig.app.importing && rig.app.importReviews.count == 1 && rig.app.importErrorMessage == nil)
            await rig.addAll()
            let saved = try #require(rig.app.shell.profiles.first)
            #expect(saved.name == "Imported tunnel" && saved.peers.count == 3)
            #expect(saved.interface.mtu == 1380 && saved.interface.listenPort == 51999)
            // With no sheet open it is the window's message.
            for text in without {
                rig.app.importing = false
                rig.app.importErrorMessage = nil
                rig.app.importPasted(text)
                #expect(rig.app.importErrorMessage == line && rig.app.shell.operationMessage == line)
                #expect(!rig.app.importing && rig.app.importReviews.isEmpty)
            }
            #expect(try await rig.app.profileStore.list().map(\.name) == ["Imported tunnel"])
        }
    }
#endif
