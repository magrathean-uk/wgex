// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// M07-T09 (DEC-110 item 21): a .zip of several tunnels opens the ticked review list; a one-tunnel file keeps the
    /// Review Tunnel sheet.
    @MainActor
    @Suite("M07-T09 multi-tunnel import list", .timeLimit(.minutes(1)))
    private struct MacImportSelectionTests {
        @Test func `two valid tunnels are both ticked, show their servers and Add All saves both`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let app = try await importZip([("Home", "ipv6-dual-stack"), ("Office", "multi-peer-split")], root: root)
            let reviews = app.importReviews
            try #require(reviews.count == 2)
            let selection = MacImportSelection()
            #expect(reviews.allSatisfy(selection.isTicked))
            #expect(selection.buttonTitle(in: reviews) == "Add All")
            #expect(MacImportSelection.endpoint(reviews[0]).contains("2001:db8::1"))
            #expect(MacImportSelection.endpoint(reviews[1]).contains("vpn.example.test"))
            await app.confirmAllImports(only: selection.ticked(in: reviews))?.value
            #expect(app.shell.profiles.count == 2)
            #expect(app.importReviews.isEmpty)
            // The archive was chosen from disk and is fully added, so the sheet stays to offer the Trash.
            #expect(app.importing && app.importSession.trashOffers.count == 1)
            app.keepImportSources()
            #expect(!app.importing)
            #expect(try await app.profileStore.list().count == 2)
        }

        @Test func `an invalid entry shows why and cannot be ticked`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let app = try await importZip([("Home", "ipv6-dual-stack"), ("Broken", nil), ("Office", "multi-peer-split")], root: root)
            let reviews = app.importReviews
            try #require(reviews.count == 3)
            let broken = reviews[1]
            var selection = MacImportSelection()
            #expect(!broken.canImport)
            #expect(!selection.isTicked(broken))
            selection.set(broken, ticked: true)
            #expect(!selection.isTicked(broken))
            let reason = try #require(MacTunnelProblems.lines(broken.diagnostics, nameIsEmpty: broken.name.isEmpty).first)
            #expect(reason != MacStrings.readyToAdd && !reason.isEmpty)
            #expect(selection.buttonTitle(in: reviews) == "Add All")
            #expect(selection.ticked(in: reviews).count == 2)
            await app.confirmAllImports(only: selection.ticked(in: reviews))?.value
            #expect(app.shell.profiles.count == 2)
            #expect(app.importReviews.isEmpty)
            #expect(!app.importing)
        }

        @Test func `unticking changes the button to Add with the count and saves only the ticked`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let app = try await importZip([("Home", "ipv6-dual-stack"), ("Office", "multi-peer-split")], root: root)
            let reviews = app.importReviews
            try #require(reviews.count == 2)
            var selection = MacImportSelection()
            selection.set(reviews[1], ticked: false)
            #expect(selection.buttonTitle(in: reviews) == "Add 1")
            #expect(MacStrings.addCount(1) == "Add 1")
            selection.set(reviews[0], ticked: false)
            #expect(selection.buttonTitle(in: reviews) == "Add 0")
            #expect(selection.ticked(in: reviews).isEmpty)
            selection.set(reviews[0], ticked: true)
            #expect(selection.buttonTitle(in: reviews) == "Add 1")
            let name = reviews[0].name
            await app.confirmAllImports(only: selection.ticked(in: reviews))?.value
            #expect(app.shell.profiles.map(\.name) == [name])
            #expect(app.importReviews.isEmpty)
            // The unticked tunnel came from the same archive, so the archive is not offered for the Trash.
            #expect(app.importSession.trashOffers.isEmpty)
            #expect(!app.importing)
            #expect(try await app.profileStore.list().count == 1)
            let sheet = try source("Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacImportSheet.swift")
            #expect(sheet.contains(".disabled(ticked.isEmpty || session.isPreparing)"))
            #expect(sheet.contains("confirmAll(ticked)"))
        }

        @Test func `a one-tunnel file keeps the Review Tunnel sheet`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let zipped = try await importZip([("Home", "ipv6-dual-stack")], root: root)
            #expect(zipped.importReviews.count == 1)
            let app = MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
            app.importURLs([EditorFixtures.root.appendingPathComponent("conf/ipv6-dual-stack.conf")])
            #expect(app.importReviews.count == 1)
            let sheet = try source("Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacImportSheet.swift")
            #expect(sheet.contains("if reviews.count > 1 {\n                    listContent"))
            #expect(sheet.contains("} else if let review = reviews.first {\n                    reviewContent(review)"))
            let ids = Set(WGEXAccessibility.catalogue.map(\.id))
            for id in ["item", "itemTick", "itemEndpoint", "addAll"] {
                #expect(ids.contains("wgex.importReview.\(id)"))
            }
        }

        /// M07-T11 (lab run 5, M07-IMPORT-ZIP serversShown): each list row is one combined element labelled with the name
        /// alone, which hid the server; the row carries the server as its value.
        /// The server text itself is MacImportSelection.endpoint (checked in the first test above).
        @Test func `each zip list row exposes its server`() throws {
            let lines = try source("Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacImportSheet+Rows.swift")
                .split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.hasPrefix("//") }
            let item = try #require(lines.firstIndex(of: #".wgexAX(.importReview, "item", label: review.name, item: String(index))"#))
            // The row contains its Details disclosure, so it cannot be one combined element; it still carries its server.
            #expect(lines[item - 3] == ".accessibilityElement(children: .contain)")
            #expect(lines[item - 2] == ".accessibilityLabel(review.name)")
            #expect(lines[item - 1] == ".accessibilityValue(endpoint)", "the row carries its server")
        }

        // MARK: Helpers

        /// Writes a .zip whose entries are fixture files, or unparsable text for a nil fixture, and imports it.
        private func importZip(_ entries: [(String, String?)], root: URL) async throws -> MacAppModel {
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            let destination = try await MacTunnelArchive.write(
                names: entries.map(\.0), to: root.appendingPathComponent("tunnels.zip"),
            ) { index in
                var data = try entries[index].1.map { try Data(EditorFixtures.bytes($0)) } ?? Data("not a configuration\n".utf8)
                return try SecretText(bytes: SecretBytes(wiping: &data))
            }
            let app = MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
            app.importURLs([destination])
            return app
        }

        private func source(_ path: String) throws -> String {
            let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            return try String(contentsOf: root.appending(path: path), encoding: .utf8)
        }
    }

    // MARK: Several tunnels against the saved ones and each other

    private extension MacImportSelectionTests {
        @Test func `a tunnel whose key is already saved starts unticked and Replace or a tick adds it`() throws {
            let review = try ImportReviewModel(parsed: EditorFixtures.parsed())
            review.existingProfiles = [review.profile.importedCopy(id: UUID(), macOptions: MacProfileOptions())]
            var selection = MacImportSelection(leavesOutSavedKeys: true)
            #expect(MacImportSelection().isTicked(review), "only the Mac's list leaves it out")
            #expect(!selection.isTicked(review))
            #expect(selection.buttonTitle(in: [review]) == "Add 0")
            review.setReplacing(true)
            #expect(selection.isTicked(review))
            review.setReplacing(false)
            #expect(!selection.isTicked(review))
            selection.set(review, ticked: true)
            #expect(selection.isTicked(review), "Keep both is still a choice")
            selection.set(review, ticked: false)
            #expect(!selection.isTicked(review))
        }

        @Test func `two files with one name and key show the number and the shared key, and are saved so`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let first = try ImportReviewModel(parsed: EditorFixtures.parsed())
            let second = try ImportReviewModel(parsed: EditorFixtures.parsed())
            let both = ImportBatchPlan([first, second], existing: []) { _ in true }
            #expect(both[first]?.name == "Home" && both[first]?.sharesKeyWith == nil)
            #expect(both[second]?.name == "Home 2" && both[second]?.sharesKeyWith == "Home")
            let secondOnly = ImportBatchPlan([first, second], existing: []) { $0 === second }
            #expect(secondOnly[second]?.name == "Home" && secondOnly[second]?.sharesKeyWith == nil)
            let app = MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
            app.importReviews = [first, second]
            await app.confirmAllImports()?.value
            #expect(app.shell.profiles.map(\.name) == ["Home", "Home 2"])
        }

        @Test func `only the first of two replacements of one tunnel replaces it`() throws {
            let saved = TunnelProfile(name: "Home")
            let reviews = try [
                ImportReviewModel(parsed: EditorFixtures.parsed(), existingProfiles: [saved]),
                ImportReviewModel(parsed: EditorFixtures.parsed("multi-peer-split"), existingProfiles: [saved]),
            ]
            for review in reviews { review.setReplacing(true) }
            let plan = ImportBatchPlan(reviews, existing: [saved]) { _ in true }
            #expect(plan[reviews[0]]?.replacing == saved.id && plan[reviews[0]]?.name == "Home")
            #expect(plan[reviews[1]]?.replacing == nil && plan[reviews[1]]?.name == "Home 2")
        }

        @Test func `Replace chosen before another file joins the review is what Add All does`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([("Home.conf", RoundTripKit.config(seed: 1))])
            await rig.addAll()
            rig.app.keepImportSources()
            let home = try #require(rig.app.shell.profiles.first)
            try rig.importFiles([("Home.conf", RoundTripKit.config(seed: 1, peers: 2))], folder: "changed")
            try #require(rig.app.importReviews.first).setReplacing(true)
            try rig.importFiles([("Office.conf", RoundTripKit.config(seed: 2))], folder: "changed")
            #expect(rig.app.importReviews.count == 2)
            await rig.addAll()
            #expect(rig.app.shell.profiles.map(\.name) == ["Home", "Office"])
            let stored = try await rig.app.profileStore.load(home.id)
            #expect(stored.name == "Home" && stored.peers.count == 2)
        }

        @Test func `one bad file does not tell the person to cancel the others`() throws {
            let bad = ImportReviewModel(parseError: ConfigParseError.invalidUTF8, name: "Bad")
            let good = try ImportReviewModel(parsed: EditorFixtures.parsed())
            #expect(MacImportGuidance.listStep([good]) == nil)
            let step = try #require(MacImportGuidance.listStep([good, bad]))
            #expect(step.hasPrefix("1 tunnel cannot be added.") && !step.contains("Cancel"))
            #expect(MacImportGuidance.listStep([bad, bad])?.contains("Cancel") == true)
        }

        @Test func `the single review and a row of the list show the same hook review and duplicate choice`() throws {
            let sheet = try source("Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacImportSheet.swift")
            let rows = try source("Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacImportSheet+Rows.swift")
            for layout in [sheet, rows] {
                #expect(layout.contains("hookReview(review)"))
                #expect(layout.contains("duplicateChoice("))
                #expect(layout.contains("ImportIPv6PolicyPicker(model: review)"))
            }
        }
    }
#endif
