// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// Issues #39 and #53 and the owner's Mac import decisions: every item accounted for, bounded reads, visible outcomes,
    /// cached review evaluation, superseded preparation, and the Trash offer.
    @MainActor
    @Suite("Mac import outcomes", .timeLimit(.minutes(3)))
    private struct MacImportOutcomeTests {
        private static let fixture = EditorFixtures.root.appendingPathComponent("conf/ipv6-dual-stack.conf")

        private func app(_ root: URL) -> MacAppModel {
            MacAppModel(arguments: ["-WGEXFakeBackend"], container: root, applyDockPolicy: { _ in })
        }

        /// `count` copies of the fixture, each under its own name, in a fresh directory.
        private func files(_ count: Int, in root: URL) throws -> [URL] {
            let directory = root.appendingPathComponent("files", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let data = try Data(contentsOf: Self.fixture)
            return try (0 ..< count).map { index in
                let url = directory.appendingPathComponent("tunnel\(index).conf")
                try data.write(to: url)
                return url
            }
        }

        // MARK: #39 every item is accounted for

        @Test func `more than 64 files are all read`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            try model.importURLs(files(70, in: root))
            #expect(model.importReviews.count == 70)
            #expect(model.importSession.skipped.isEmpty)
        }

        @Test func `files beyond the review limit are listed as not read with a reason`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let urls = try files(MacAppModel.maximumReviews + 3, in: root)
            model.importURLs(urls)
            #expect(model.importReviews.count == MacAppModel.maximumReviews)
            #expect(model.importSession.skipped.map(\.name) == urls.suffix(3).map(\.lastPathComponent))
            #expect(model.importSession.skipped.allSatisfy { $0.reason == ImportCopy.overLimit })
        }

        @Test func `a conf over 256 KiB is refused with a clear reason and others still load`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            var urls = try files(1, in: root)
            let big = root.appendingPathComponent("files/big.conf")
            try Data(repeating: 35, count: MacImportSources.maximumConfBytes + 1).write(to: big)
            let exact = root.appendingPathComponent("files/exact.conf")
            try Data(repeating: 35, count: MacImportSources.maximumConfBytes).write(to: exact)
            urls += [big, exact]
            model.importURLs(urls)
            #expect(model.importSession.skipped.map(\.reason) == [ImportCopy.confFileTooLarge])
            #expect(model.importSession.skipped.map(\.name) == ["big.conf"])
            #expect(model.importReviews.map(\.name) == ["tunnel0", "exact"], "256 KiB exactly is still read")
            #expect(model.importErrorMessage != nil)
        }

        @Test func `a missing file is listed as not read`() {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            model.importURLs([root.appendingPathComponent("gone.conf")])
            #expect(model.importSession.skipped.map(\.reason) == [ImportCopy.notFound])
            #expect(model.importReviews.isEmpty)
        }

        @Test func `a file that cannot be read is not echoed and keeps the sheet open`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            let locked = root.appendingPathComponent("locked.conf")
            try Data([35]).write(to: locked)
            try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: locked.path)
            model.importURLs([locked])
            #expect(model.importSession.skipped.map(\.reason) == [ImportCopy.unreadable])
            #expect(model.importing)
        }

        @Test func `a review with warnings can be added and shows its summary and warnings first`() throws {
            let review = try ImportReviewModel(parsed: EditorFixtures.parsed("ipv6-dual-stack"))
            let summary = review.summary
            #expect(summary.peerCount == 1)
            #expect(summary.destination == ImportCopy.destinationNew)
            #expect(!summary.routes.isEmpty && !summary.addresses.isEmpty && !summary.dns.isEmpty)
            #expect(summary.warnings == review.warnings)
            let existing = TunnelProfile(name: review.name)
            review.existingProfiles = [existing]
            #expect(review.summary.destination == ImportCopy.destinationNumbered)
            review.setReplacing(true)
            #expect(review.summary.destination == ImportCopy.destinationReplaces(existing.name))
        }

        @Test func `an invalid row states why it is unavailable`() {
            let review = ImportReviewModel(
                parseError: ConfigParseError.diagnostics([ConfigDiagnostic(severity: .error, code: .invalidKey)]), name: "Broken",
            )
            #expect(!review.canImport)
            #expect(!MacTunnelProblems.lines(review.diagnostics).isEmpty)
        }

        // MARK: #39 failure, retry, and states

        private func twoFailingApp(root: URL, failing: [UUID]) throws -> (MacAppModel, [ImportReviewModel]) {
            let persistence = MacPersistence(container: root, simulated: true)
            let secrets = InMemorySecretStore()
            let service = FakeServiceController(initial: .enabled)
            let shell = MacShellModel(
                dependencies: MacShellDependencies(backend: FakeTunnelBackend(), service: service, simulated: true), status: .idle,
            )
            let failing = FailLog(ids: failing)
            let repository = MacProfileRepository(container: root, store: persistence.store, secrets: secrets, installProfile: { profile in
                if failing.ids.contains(profile.id) {
                    failing.ids.removeAll { $0 == profile.id }
                    throw TunnelError.backendUnavailable
                }
            })
            let model = MacAppModel(composition: MacAppComposition(
                persistence: persistence, secretStore: secrets, daemon: nil, shell: shell, repository: repository, fakeService: service,
            ), preferencesLoader: nil, applyDockPolicy: { _ in })
            var reviews: [ImportReviewModel] = []
            for (name, fixture) in [("Alpha", "ipv6-dual-stack"), ("Bravo", "multi-peer-split")] {
                var bytes = try EditorFixtures.bytes(fixture)
                let parsed = try parseWgQuick(&bytes, name: name)
                reviews.append(ImportReviewModel(parsed: consume parsed))
            }
            failing.ids = [reviews[1].profile.id]
            model.importReviews = reviews
            model.importing = true
            return (model, reviews)
        }

        @MainActor private final class FailLog {
            var ids: [UUID]
            init(ids: [UUID]) { self.ids = ids }
        }

        @Test func `a failure on the last item keeps its reason, the added list and a retry`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let (model, reviews) = try twoFailingApp(root: root, failing: [])
            #expect(reviews[1].saveState == .idle)
            await model.confirmAllImports()?.value
            // One review remains (so the sheet shows the single review) and says why, and what was already added.
            #expect(model.importReviews.count == 1 && model.importReviews[0] === reviews[1])
            guard case let .failed(reason) = reviews[1].saveState else { Issue.record("not failed"); return }
            #expect(!reason.isEmpty)
            #expect(reviews[1].canImport, "the retry action stays available")
            #expect(reviews[0].saveState == .saved)
            #expect(model.importSession.addedNames == ["Alpha"])
            let before = try await model.profileStore.list()
            // Retry through the single review's own path saves only the failed one.
            let review = reviews[1]
            review.confirm { profile, secrets in
                _ = try model.confirmImport(profile, secrets: secrets, connect: false, replacing: nil)
            }
            #expect(review.saveState == .saving, "a save in progress is its own state")
            #expect(!review.canImport, "and cannot be submitted again")
            for _ in 0 ..< 200 where model.importSaving { try await Task.sleep(for: .milliseconds(10)) }
            let after = try await model.profileStore.list()
            #expect(after.count == before.count + 1)
            #expect(review.saveState == .saved)
            #expect(Set(model.importSession.addedNames).count == 2)
        }

        // MARK: #53 reuse and invalidation

        @Test func `unchanged inputs are validated once however often the review is read`() throws {
            let review = try ImportReviewModel(parsed: EditorFixtures.parsed("ipv6-dual-stack"))
            for _ in 0 ..< 50 {
                _ = review.diagnostics; _ = review.canImport; _ = review.summary; _ = review.duplicates; _ = review.nameHasError
                _ = review.sourceErrors; _ = review.replacementCandidate
            }
            #expect(review.evaluationCount == 1)
        }

        @Test func `edits and profile changes still invalidate the affected results`() throws {
            let review = try ImportReviewModel(parsed: EditorFixtures.parsed("ipv6-dual-stack"))
            #expect(review.canImport)
            review.name = ""
            #expect(!review.canImport && review.nameHasError)
            review.name = "Home"
            #expect(review.canImport)
            let other = TunnelProfile(name: "Home")
            review.existingProfiles = [other]
            #expect(review.duplicates.contains { $0.sameName })
            #expect(review.replacementCandidate == other.id)
            review.setReplacing(true)
            #expect(review.isReplacing)
            review.existingProfiles = []
            #expect(!review.isReplacing && review.duplicates.isEmpty, "losing the tunnel ends the decision")
            #expect(review.evaluationCount == 6)
        }

        @Test func `a newer import joins the running preparation and every file is accounted for`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let urls = try files(5, in: root)
            let first = model.startImport(Array(urls[0 ... 2]))
            #expect(model.importSession.progress?.total == 3)
            let second = model.startImport([urls[3]])
            model.importURLs([urls[4]])
            #expect(model.importSession.progress?.total == 5)
            await first.value; await second.value
            #expect(model.importReviews.map(\.name) == (0 ..< 5).map { "tunnel\($0)" })
            #expect(model.importSession.skipped.isEmpty)
            #expect(model.importSession.progress == nil && model.importSession.task == nil)
        }

        @Test func `an import cancelled during preparation leaves nothing in the one that replaces it`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let urls = try files(3, in: root)
            let folder = root.appendingPathComponent("folder", isDirectory: true)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            try FileManager.default.copyItem(at: urls[0], to: folder.appendingPathComponent("inside.conf"))
            var replacement: Task<Void, Never>?
            // Called between two reads, with the first file reviewed and the folder's file still queued.
            model.folderListed = { [weak model] in
                guard let model else { return }
                model.folderListed = nil
                #expect(model.importReviews.map(\.name) == ["tunnel0"])
                #expect(model.importSession.queue.count == 1)
                model.cancelImport()
                replacement = model.startImport([urls[1], urls[2]])
            }
            await model.startImport([urls[0], folder]).value
            try await #require(replacement).value
            #expect(model.importReviews.map(\.name) == ["tunnel1", "tunnel2"])
            #expect(model.importSession.sources.map(\.url) == [urls[1], urls[2]])
            #expect(model.importSession.skipped.isEmpty && model.importSession.queue.isEmpty)
            #expect(model.importSession.progress == nil && model.importSession.task == nil)
        }

        @Test func `preparation reports progress and finishes with every file`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            let task = try model.startImport(files(5, in: root))
            #expect(model.importSession.isPreparing && model.importReviews.isEmpty)
            await task.value
            #expect(model.importReviews.count == 5 && !model.importSession.isPreparing)
        }

        /// Measures reading and parsing against evaluating a large synthetic batch; prints the numbers for WORKER-NOTES.md.
        @Test func `measure reading, review and validation for small and large batches`() throws {
            for count in [10, 400] {
                let root = MacWorkflowTests.scratch()
                defer { try? FileManager.default.removeItem(at: root) }
                let model = app(root)
                let urls = try files(count, in: root)
                let clock = ContinuousClock()
                let read = clock.measure { model.importURLs(urls) }
                let first = clock.measure { for review in model.importReviews { _ = review.diagnostics } }
                let again = clock.measure { for _ in 0 ..< 10 { for review in model.importReviews { _ = review.diagnostics } } }
                print("MEASURE batch=\(count) read+parse=\(read) first-validation=\(first) ten-rereads=\(again)")
                #expect(model.importReviews.count == count)
            }
        }

        // MARK: Trash offer

        @Test func `a fully added file is offered for the Trash and nothing moves before the click`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            var trashed: [URL] = []
            model.trashItem = { trashed.append($0) }
            let urls = try files(2, in: root)
            model.importURLs(urls)
            await model.confirmAllImports()?.value
            #expect(model.importing, "the sheet stays to ask")
            #expect(model.importSession.trashOffers.map(\.url) == urls)
            #expect(trashed.isEmpty, "never without the click")
            model.moveImportSourcesToTrash()
            #expect(trashed == urls)
            #expect(!model.importing && model.importSession.trashOffers.isEmpty)
            #expect(FileManager.default.fileExists(atPath: urls[0].path), "the seam moved nothing; nothing was deleted")
        }
    }

    private extension MacImportOutcomeTests {
        @Test func `keep file closes without moving anything and a partly added archive is not offered`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            var trashed: [URL] = []
            model.trashItem = { trashed.append($0) }
            let urls = try files(2, in: root)
            model.importURLs(urls)
            await model.confirmAllImports(only: [model.importReviews[0]])?.value
            #expect(model.importSession.trashOffers.map(\.url) == [urls[0]], "only the file whose tunnels were all added")
            model.keepImportSources()
            #expect(trashed.isEmpty && !model.importing)
        }

        @Test func `a failed move keeps the offer and says the file still holds keys`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            model.trashItem = { _ in throw CocoaError(.fileWriteNoPermission) }
            try model.importURLs(files(1, in: root))
            await model.confirmAllImports()?.value
            model.moveImportSourcesToTrash()
            #expect(model.importSession.trashFailed && model.importSession.trashOffers.count == 1 && model.importing)
        }

        @Test func `pasted text is never offered for the Trash`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let model = app(root)
            var bytes = try EditorFixtures.bytes("ipv6-dual-stack")
            let parsed = try parseWgQuick(&bytes, name: "Pasted")
            model.importReviews = [ImportReviewModel(parsed: consume parsed)]
            model.importing = true
            await model.confirmAllImports()?.value
            #expect(model.importSession.trashOffers.isEmpty && !model.importing)
        }

        // MARK: Document types

        @Test func `the Mac app registers conf and zip for Open With`() throws {
            let plist = EditorFixtures.root.deletingLastPathComponent().deletingLastPathComponent()
                .appendingPathComponent("Apps/WGEXMac/Info.plist")
            let info = try #require(try PropertyListSerialization.propertyList(
                from: Data(contentsOf: plist), format: nil,
            ) as? [String: Any])
            let types = (info["CFBundleDocumentTypes"] as? [[String: Any]] ?? []).flatMap { $0["LSItemContentTypes"] as? [String] ?? [] }
            #expect(types.contains("com.wireguard.config") && types.contains("public.zip-archive"))
        }
    }
#endif
