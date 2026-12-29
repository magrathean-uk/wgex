// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXUI

    /// Issue #204: a file that launches WGEX is reviewed against the saved tunnels, however late they load, and an open review
    /// follows every later change of that list.
    @MainActor
    @Suite("Mac import during launch", .timeLimit(.minutes(1)))
    private struct MacImportLaunchTests {
        /// Holds the first load, which reads the preferences before the tunnels.
        private final class LoadGate {
            private var held: CheckedContinuation<Void, Never>?
            private var arrival: CheckedContinuation<Void, Never>?

            func wait() async {
                await withCheckedContinuation { held = $0; arrival?.resume(); arrival = nil }
            }

            func entered() async {
                guard held == nil else { return }
                await withCheckedContinuation { arrival = $0 }
            }

            func release() {
                held?.resume(); held = nil
            }
        }

        /// What a review and its row say about the saved tunnels.
        private struct Verdict: Equatable {
            var duplicates: [ImportDuplicate]
            var candidate: UUID?
            var target: UUID?
            var canImport: Bool
            var ticked: Bool
            var uniqueName: String
            var plannedName: String?
        }

        private func verdicts(_ app: MacAppModel) -> [Verdict] {
            let reviews = app.importReviews
            let selection = MacImportSelection(leavesOutSavedKeys: true)
            let plan = ImportBatchPlan(reviews, existing: reviews.first?.existingProfiles ?? []) { selection.isTicked($0) }
            return reviews.map { review in
                Verdict(
                    duplicates: review.duplicates, candidate: review.replacementCandidate, target: review.replacementTarget,
                    canImport: review.canImport, ticked: selection.isTicked(review),
                    uniqueName: MacImportNaming.unique(review.name, among: review.existingProfiles), plannedName: plan[review]?.name,
                )
            }
        }

        /// A container that holds one saved tunnel, Home, with the key of seed 1.
        private func savedHome() async throws -> (rig: MacRig, home: TunnelProfile) {
            let rig = try MacRig()
            try rig.importFiles([("Home.conf", RoundTripKit.config(seed: 1))])
            await rig.addAll()
            rig.app.keepImportSources()
            return try (rig, #require(rig.app.shell.profiles.first))
        }

        private func write(_ files: [(String, String)], in root: URL) throws -> [URL] {
            let directory = root.appendingPathComponent("opened", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            return try files.map { name, text in
                let url = directory.appendingPathComponent(name)
                try Data(text.utf8).write(to: url)
                return url
            }
        }

        /// Launches over `saved` with `files`, holds the first load, lets `whileHeld` act, then releases it.
        private func coldOpen(
            _ files: [URL], over saved: MacRig, whileHeld: (MacAppModel) throws -> Void = { _ in },
        ) async throws -> MacAppModel {
            let gate = LoadGate()
            let app = try MacRig(root: saved.root, secrets: saved.secrets, preferencesLoader: {
                await gate.wait()
                return MacPreferences()
            }).app
            app.willFinishLaunching(event: nil)
            app.openFiles(files)
            #expect(app.importing && app.pendingWindowOpens == 1, "the window opens at once")
            #expect(app.importReviews.count == files.count)
            #expect(app.awaitsSavedTunnels, "before the first load has begun")
            let loading = Task { await app.start() }
            await gate.entered()
            #expect(app.awaitsSavedTunnels && app.shell.profiles.isEmpty)
            #expect(app.confirmAllImports() == nil)
            try whileHeld(app)
            gate.release()
            await loading.value
            #expect(!app.awaitsSavedTunnels)
            return app
        }

        private func warmOpen(_ files: [URL], over saved: MacRig) async throws -> MacAppModel {
            let app = try MacRig(root: saved.root, secrets: saved.secrets).app
            await app.start()
            app.openFiles(files)
            return app
        }

        @Test func `a file that launches WGEX gets the same name warning, Replace target and unique name as a later one`() async throws {
            let (saved, home) = try await savedHome()
            defer { try? FileManager.default.removeItem(at: saved.root) }
            let files = try write([("Home.conf", RoundTripKit.config(seed: 2))], in: saved.root)
            let cold = try await coldOpen(files, over: saved) { app in
                let review = try #require(app.importReviews.first)
                #expect(review.duplicates.isEmpty)
                let added = review.confirm { profile, secrets in
                    _ = try app.confirmImport(profile, secrets: secrets, connect: false, replacing: nil)
                }
                #expect(!added && !app.importSaving)
            }
            defer { cold.stopObserving() }
            let warm = try await warmOpen(files, over: saved)
            defer { warm.stopObserving() }
            #expect(verdicts(cold) == verdicts(warm))
            let verdict = try #require(verdicts(cold).first)
            #expect(verdict.duplicates.map(\.id) == [home.id])
            #expect(verdict.duplicates.allSatisfy { $0.sameName && !$0.samePublicKey })
            #expect(verdict.candidate == home.id && verdict.target == nil && verdict.uniqueName == "Home 2")

            try #require(cold.importReviews.first).setReplacing(true)
            await cold.confirmAllImports()?.value
            #expect(cold.shell.profiles.map(\.id) == [home.id])
            #expect(cold.shell.profiles.first?.interface.publicKey != home.interface.publicKey)
        }

        @Test func `a shared key is found once the tunnels load, and the edited name stays`() async throws {
            let (saved, home) = try await savedHome()
            defer { try? FileManager.default.removeItem(at: saved.root) }
            let files = try write([("Office.conf", RoundTripKit.config(seed: 1))], in: saved.root)
            var selection = MacImportSelection(leavesOutSavedKeys: true)
            let app = try await coldOpen(files, over: saved) { app in
                let review = try #require(app.importReviews.first)
                review.name = "Travel"
                // A tick made before the key is known to be saved does not count as "keep both".
                selection.set(review, ticked: false)
                selection.set(review, ticked: true)
                #expect(selection.isTicked(review))
            }
            defer { app.stopObserving() }
            let review = try #require(app.importReviews.first)
            #expect(review.name == "Travel")
            #expect(review.duplicates.map(\.id) == [home.id])
            #expect(review.duplicates.allSatisfy { !$0.sameName && $0.samePublicKey })
            #expect(review.replacementCandidate == home.id && !review.isReplacing)
            #expect(!selection.isTicked(review))
        }

        @Test func `several files opened at launch are judged as a later opening judges them`() async throws {
            let (saved, home) = try await savedHome()
            defer { try? FileManager.default.removeItem(at: saved.root) }
            let files = try write([
                ("Home.conf", RoundTripKit.config(seed: 2)), ("Same key.conf", RoundTripKit.config(seed: 1)),
                ("New.conf", RoundTripKit.config(seed: 3)),
            ], in: saved.root)
            let cold = try await coldOpen(files, over: saved)
            defer { cold.stopObserving() }
            let warm = try await warmOpen(files, over: saved)
            defer { warm.stopObserving() }
            #expect(verdicts(cold) == verdicts(warm))
            #expect(verdicts(cold).map(\.candidate) == [home.id, home.id, nil])
            #expect(verdicts(cold).map(\.ticked) == [true, false, true])
            #expect(verdicts(cold).first?.plannedName == "Home 2")
        }

        @Test func `a Replace target removed on activation ends the choice for good`() async throws {
            let (saved, home) = try await savedHome()
            defer { try? FileManager.default.removeItem(at: saved.root) }
            let files = try write([("Home.conf", RoundTripKit.config(seed: 2))], in: saved.root)
            let app = try await warmOpen(files, over: saved)
            defer { app.stopObserving() }
            let review = try #require(app.importReviews.first)
            review.setReplacing(true)
            #expect(review.replacementTarget == home.id)
            await app.applicationActivated()
            #expect(review.replacementTarget == home.id, "an unchanged list keeps the choice")
            // Another copy of WGEX deleted it.
            try await app.profileStore.delete(home.id)
            await app.applicationActivated()
            #expect(app.shell.profiles.isEmpty)
            #expect(review.duplicates.isEmpty && review.replacementCandidate == nil && !review.isReplacing)
            app.shell.profiles.append(home)
            #expect(review.replacementCandidate == home.id)
            #expect(!review.isReplacing, "Replace is chosen again")
        }

        @Test func `a review that is saving is not compared with its own tunnel`() throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([("Home.conf", RoundTripKit.config(seed: 1)), ("Home.conf", RoundTripKit.config(seed: 1))])
            let reviews = rig.app.importReviews
            try #require(reviews.count == 2)
            reviews[0].markSaving()
            rig.app.shell.profiles.append(reviews[0].profile)
            #expect(reviews[0].duplicates.isEmpty)
            #expect(reviews[1].duplicates.map(\.id) == [reviews[0].profile.id])
        }

        @Test func `every button that adds waits for the saved tunnels`() throws {
            var root = URL(filePath: #filePath)
            for _ in 0 ..< 5 { root.deleteLastPathComponent() }
            func source(_ path: String) throws -> String { try String(contentsOf: root.appending(path: path), encoding: .utf8) }
            let sheet = try source("Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacImportSheet.swift")
            #expect(sheet.components(separatedBy: "session.isPreparing || awaitsSavedTunnels)").count == 3)
            #expect(sheet.contains(".disabled(ticked.isEmpty || session.isPreparing).disabled(awaitsSavedTunnels)"))
            #expect(try source("Apps/WGEXMac/WGEXMacApp.swift").contains("awaitsSavedTunnels: model.awaitsSavedTunnels"))
        }
    }
#endif
