// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import Foundation
    import UniformTypeIdentifiers
    import WGEXCore
    import WGEXProfileStore
    import WGEXUI

    /// The Add a Tunnel actions setup step 3 hands to the main window.
    public enum MacSetupAddAction: Equatable, Sendable {
        case chooseFile, paste, createEmpty, drop([URL])
        /// Setup's "Bring your WireGuard tunnels": the file picker, or files dropped on the step. Setup returns afterwards.
        case migrationChoose, migrationDrop([URL])
    }

    public extension MacAppModel {
        func openImport() {
            // A session that is saving or reading is not cleared: the sheet that holds it comes forward instead. So is one
            // that holds an added file whose Keep or Move to Trash choice is still open: that choice is never lost.
            if importing, importSaving || importSession.isPreparing || hasUndecidedSources {
                return
            }
            resetImportSession()
            importReviews = []; importErrorMessage = nil; importing = true
        }

        /// The menu bar and the File menu open the window's own importer, then bring the window forward.
        func openImportInMainWindow(show: () -> Void) {
            openImport(); show()
        }

        /// Setup step 3 (SPEC 7): a row or a dropped file closes setup first; the main window runs the action once the
        /// setup sheet has gone (`setupSheetDismissed`), so its Review, Edit or picker never stacks on the setup sheet.
        func leaveSetup(then action: MacSetupAddAction) {
            pendingSetupAction = action
            shell.routeWindow(.importTunnel)
        }

        /// The setup sheet has gone; a pending step 3 action runs now in the main window.
        func setupSheetDismissed() {
            guard let action = pendingSetupAction else { return }
            pendingSetupAction = nil
            switch action {
            case .chooseFile: chooseImportFile()
            case .paste: pasteImport()
            case .createEmpty: openNewProfile()
            case let .drop(urls): startImport(urls)
            case .migrationChoose:
                chooseImportFile()
                resumeSetupAfterImport()
            case let .migrationDrop(urls):
                startImport(urls)
                resumeSetupAfterImport()
            }
        }

        /// Files whose tunnels were all added and whose Keep or Move to Trash choice has not been made: the session is
        /// reset on every answer, so any such file is still waiting.
        private var hasUndecidedSources: Bool { importSession.sources.contains(where: \.fullyAdded) }

        /// Cancel leaves what an earlier import in this sheet already added. If a file from it still awaits its choice,
        /// the result sheet comes back with it; nothing is trashed by cancelling, and closing without a choice keeps it.
        func cancelImport() {
            guard hasUndecidedSources else {
                resetImportSession()
                importing = false; importReviews = []; importErrorMessage = nil
                return
            }
            importSession.task?.cancel(); importSession.task = nil
            importSession.request += 1
            importSession.progress = nil; importSession.queue = []; importSession.skipped = []
            importSession.sources.removeAll { !$0.fullyAdded }
            importReviews = []; importErrorMessage = nil
            if !offerTrashForAddedSources() {
                resetImportSession(); importing = false
            }
        }

        /// Import from File…: the file picker, then Review Tunnel for what it returns. No image or QR source on the Mac (D8).
        func chooseImportFile() {
            // A fresh import (menu, empty page, setup) starts clean; an open Add sheet keeps the reviews it already holds.
            if !importing {
                resetImportSession()
                importReviews = []; importErrorMessage = nil
            }
            let panel = NSOpenPanel()
            panel.allowedContentTypes = [.data, .zip]
            panel.allowsMultipleSelection = true
            guard panel.runModal() == .OK else { return }
            startImport(panel.urls)
        }

        /// Paste from Clipboard: Review Tunnel for a configuration, otherwise one line saying the clipboard holds none
        /// (in the Add sheet when it is open, else as the window's message).
        func pasteImport() {
            guard !refusedWhileSaving() else { return }
            guard let text = NSPasteboard.general.string(forType: .string),
                  text.range(of: "[interface]", options: .caseInsensitive) != nil
            else {
                importErrorMessage = MacStrings.clipboardHoldsNoConfiguration
                if !importing {
                    shell.reportClipboardWithoutConfiguration()
                }
                return
            }
            importErrorMessage = nil
            var bytes = Array(text.utf8)
            reviewBytes(&bytes, name: "Imported tunnel")
        }

        /// Create Empty Tunnel from the Add sheet: the sheet closes first, then its dismissal opens the editor
        /// (`importSheetDismissed`), so two sheets are never presented from the same window at once.
        func createEmptyTunnel() {
            pendingEmptyTunnel = true
            resetImportSession()
            importing = false; importReviews = []; importErrorMessage = nil
        }

        /// The Add or Review sheet has gone; a pending Create Empty Tunnel opens the editor now.
        func importSheetDismissed() {
            if !importing {
                resetImportSession()
            }
            // Files opened while a result sheet awaited its choice are read now that it has been answered.
            if !importing, !deferredImportFiles.isEmpty {
                let files = deferredImportFiles
                deferredImportFiles = []
                startImport(files)
                return
            }
            resumeSetupAfterImport()
            guard pendingEmptyTunnel else { return }
            pendingEmptyTunnel = false
            openNewProfile()
        }

        /// A review holds at most this many tunnels (one full archive, DEC-010); more are listed as not read.
        static let maximumReviews = ZipArchiveReader.maximumEntries

        /// Open With. A file that arrives while tunnels are saving is not read; the sheet says so in its Not read list, so
        /// the file never just vanishes. One that arrives while the Trash question is showing waits until it is answered.
        func openWith(_ urls: [URL]) {
            guard importSaving else {
                if !deferWhileAwaitingChoice(urls) { importURLs(urls) }
                return
            }
            for url in urls
                where !importSession.skipped
                .contains(where: { $0.name == url.lastPathComponent && $0.reason == ImportCopy.notReadWhileSaving })
            {
                skip(url.lastPathComponent, ImportCopy.notReadWhileSaving)
            }
            importing = true
        }

        /// Reads every submitted file before returning. Used by Open With, tests and setup; the sheet's own choose and
        /// drop paths use `startImport`, which reads the same way but yields between files. While a preparation is
        /// running the files join its queue instead, so none is dropped.
        func importURLs(_ urls: [URL]) {
            guard !refusedWhileSaving() else { return }
            if importSession.task != nil {
                startImport(urls); return
            }
            let request = beginPreparation(urls.count, tracked: false)
            for url in urls {
                prepareFile(url, request: request)
            }
            endPreparation(request)
        }

        /// Reads the files one at a time on the main actor, yielding between them so progress and Cancel stay live. Files
        /// submitted while this runs join the same queue and are read after the earlier ones; Cancel stops the whole queue
        /// and nothing it reads after that is published. Nothing is accepted while tunnels are being saved.
        @discardableResult
        func startImport(_ urls: [URL]) -> Task<Void, Never> {
            guard !refusedWhileSaving(), !deferWhileAwaitingChoice(urls) else { return Task {} }
            if let running = importSession.task, !running.isCancelled {
                clearAnsweredOffers()
                importSession.queue.append(contentsOf: urls)
                let done = importSession.progress?.done ?? 0
                importSession.progress = (done, (importSession.progress?.total ?? 0) + urls.count)
                return running
            }
            let request = beginPreparation(urls.count, tracked: true)
            importSession.queue = urls
            let task = Task { [weak self] in
                while true {
                    guard let self, let url = nextQueued(request) else { break }
                    prepareFile(url, request: request)
                    if let progress = importSession.progress {
                        importSession.progress = (progress.done + 1, progress.total)
                    }
                    await Task.yield()
                }
                // No suspension between the empty queue and here: a file submitted from now on starts a new preparation.
                self?.endPreparation(request)
            }
            if importSession.request == request { importSession.task = task }
            return task
        }

        /// A file that arrives while a result sheet awaits its Keep or Move to Trash choice never replaces that sheet: it
        /// waits, and its review starts once the person has answered (`importSheetDismissed`). Nothing is decided for them.
        private func deferWhileAwaitingChoice(_ urls: [URL]) -> Bool {
            guard importing, importSession.showsTrashScreen else { return false }
            deferredImportFiles.append(contentsOf: urls)
            return true
        }

        /// A submission while tunnels are saving would be wiped or left behind by the save; it is refused with a line.
        private func refusedWhileSaving() -> Bool {
            guard importSaving else { return false }
            importErrorMessage = ImportCopy.busySaving
            return true
        }

        private func clearAnsweredOffers() {
            importSession.trashOffers = []; importSession.trashFailed = false; importSession.notices = []
            // A line about an earlier source (an empty clipboard, an unreadable file) does not describe these files.
            importErrorMessage = nil
            importing = true
        }

        private func nextQueued(_ request: Int) -> URL? {
            guard !Task.isCancelled, importSession.request == request, !importSession.queue.isEmpty else { return nil }
            return importSession.queue.removeFirst()
        }

        /// Starts a preparation. Reviews already listed stay.
        private func beginPreparation(_ total: Int, tracked: Bool) -> Int {
            importSession.task?.cancel(); importSession.task = nil
            importSession.request += 1
            importSession.queue = []
            importSession.progress = tracked && total > 0 ? (0, total) : nil
            clearAnsweredOffers()
            return importSession.request
        }

        private func endPreparation(_ request: Int) {
            guard importSession.request == request else { return }
            importSession.progress = nil; importSession.task = nil; importSession.queue = []
        }

        /// Clears everything the open Add sheet held. A running preparation is cancelled and cannot publish afterwards.
        func resetImportSession() {
            importSession.task?.cancel()
            let next = importSession.request + 1
            importSession = ImportSession()
            importSession.request = next
        }

        private func skip(_ name: String, _ reason: String) {
            // Past the limit every further file says the same; the user is told once.
            let repeated = reason == ImportCopy.overLimit && importSession.skipped.contains { $0.reason == reason }
            importSession.skipped.append(ImportSkipped(name: name, reason: reason))
            importErrorMessage = MacAppErrorCopy.resolve(MacWorkflowError.importSource).message
            if !repeated {
                shell.reportError(MacWorkflowError.importSource)
            }
        }

        /// Every file of an archive is accounted for: each tunnel has its review, each other file is named here with its reason.
        private func listSkipped(_ entries: [String], of archive: URL) {
            importSession.skipped += ImportSkipped.listing(
                entries, archive: archive.lastPathComponent, reason: ImportCopy.notAConfFile,
            )
        }

        /// A file that could not be opened or read: gone, or present but unreadable.
        private func skipUnreadable(_ url: URL) {
            let reason = FileManager.default.fileExists(atPath: url.path) ? ImportCopy.unreadable : ImportCopy.notFound
            skip(url.lastPathComponent, reason)
        }

        /// A file the source reader refused: too large, or not a configuration or archive it can read.
        private func skip(_ url: URL, failure: MacImportSources.Failure, isArchive: Bool) {
            switch failure {
            case .tooLarge:
                let plain = url.pathExtension.lowercased() == "conf" ? ImportCopy.confFileTooLarge : ImportCopy.fileTooLarge
                skip(url.lastPathComponent, isArchive ? ImportCopy.archiveTooLarge : plain)
            case .invalid, .unsupported: skip(url.lastPathComponent, ImportCopy.invalidArchive)
            }
        }

        /// One submitted file becomes reviews or one entry in the not-read list; never nothing. `request` is the preparation
        /// that asked: when another has replaced it, the result is dropped.
        private func prepareFile(_ url: URL, request: Int) {
            guard importSession.request == request else { return }
            // A full review refuses the rest without reading them.
            guard importReviews.count < Self.maximumReviews else { skip(url.lastPathComponent, ImportCopy.overLimit); return }
            let isArchive = url.pathExtension.lowercased() == "zip"
            let limit = isArchive ? MacImportSources.maximumBytes : MacImportSources.maximumConfBytes
            let access = url.startAccessingSecurityScopedResource()
            defer {
                if access {
                    url.stopAccessingSecurityScopedResource()
                }
            }
            do {
                // A regular file, and not over the limit, by its size: refused before a byte is read. `readBounded` stays as
                // the backstop for a file that grows in between.
                let identity = try MacImportSources.identity(of: url)
                guard identity.size <= limit else { throw MacImportSources.Failure.tooLarge }
                var data = try MacImportSources.readBounded(url, limit: limit)
                defer { data.resetBytes(in: 0 ..< data.count) }
                var made: [ImportReviewModel] = []
                var skippedEntries: [String] = []
                if isArchive {
                    // One bad entry still refuses the whole archive: stage the small parsed reviews, publish on success.
                    do {
                        skippedEntries = try MacImportSources.scanNamingSkipped(data) { name, bytes in
                            made.append(makeReview(&bytes, name: name))
                        }
                    } catch MacImportSources.Failure.tooLarge {
                        // The file itself was within the limit, so it is an entry or the expanded total.
                        skip(url.lastPathComponent, ImportCopy.archiveEntryTooLarge); return
                    }
                } else {
                    var bytes = Array(data)
                    made = [makeReview(&bytes, name: url.deletingPathExtension().lastPathComponent)]
                }
                guard importReviews.count + made.count <= Self.maximumReviews else {
                    skip(url.lastPathComponent, ImportCopy.overLimit); return
                }
                var source = ImportSourceFile(url: url)
                source.expected = made.count
                source.removedKeyMaterial = made.contains(where: \.removedKeyMaterialHook)
                source.otherEntries = skippedEntries.count
                source.identity = identity
                source.resolved = url.resolvingSymlinksInPath()
                source.isLink = (try? url.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) ?? false
                for review in made {
                    review.sourceID = source.id
                }
                importSession.sources.append(source)
                importReviews.append(contentsOf: made)
                listSkipped(skippedEntries, of: url)
            } catch let failure as MacImportSources.Failure {
                skip(url, failure: failure, isArchive: isArchive)
            } catch {
                skipUnreadable(url)
            }
        }

        /// A tunnel from a review was saved under `id`: it is counted as added, and its file as one tunnel closer to fully
        /// added. A tunnel that overwrote one an earlier file had added means that file no longer has its configuration in
        /// the app, so that file is never offered for the Trash.
        func importDidAdd(_ review: ImportReviewModel, as name: String, id: UUID) {
            review.markSaved()
            importSession.addedNames.append(name)
            if setupImportHolds {
                shell.recordMigrationImport(id: id, name: name)
            } else {
                shell.tunnelAddedOutsideMigration(id)
            }
            let sourceID = review.sourceID
            let index = sourceID.flatMap { id in importSession.sources.firstIndex { $0.id == id } }
            if let index {
                importSession.sources[index].added += 1
            }
            // A review with no file (a paste) replaces an earlier file's tunnel just the same.
            if let owner = importSession.savedFrom[id], let ownerIndex = importSession.sources.firstIndex(where: { $0.id == owner }) {
                let otherFile = index.map { importSession.sources[ownerIndex].resolved != importSession.sources[$0].resolved } ?? true
                if owner == sourceID || otherFile {
                    importSession.sources[ownerIndex].replaced = true
                }
            }
            importSession.savedFrom[id] = index == nil ? nil : sourceID
        }

        /// After the last save: files whose tunnels were all added are offered for the Trash, and a file that is not offered
        /// is explained, so the sheet stays open to say so. Returns whether it did. Nothing is moved until the user clicks.
        func offerTrashForAddedSources() -> Bool {
            var offers: [ImportSourceFile] = []
            var notices: [String] = []
            var seen: Set<URL> = []
            func note(_ text: String) {
                if !notices.contains(text) { notices.append(text) }
            }
            for source in importSession.sources where source.fullyAdded {
                if source.isLink {
                    note(ImportCopy.notOfferedLink((source.resolved ?? source.url).lastPathComponent, link: source.name))
                } else if source.replaced {
                    note(ImportCopy.notOfferedReplaced(source.name))
                } else if source.removedKeyMaterial {
                    note(ImportCopy.notOfferedKeyHook(source.name))
                } else if source.otherEntries > 0 {
                    note(ImportCopy.notOfferedOtherFiles(source.name, count: source.otherEntries))
                } else if source.offerable, seen.insert(source.resolved ?? source.url).inserted {
                    // The same file submitted twice is one offer.
                    offers.append(source)
                }
            }
            importSession.trashOffers = offers
            importSession.notices = notices
            // A file Open With could not read while saving keeps the sheet open to say so.
            return !offers.isEmpty || !notices.isEmpty || importSession.skipped.contains { $0.reason == ImportCopy.notReadWhileSaving }
        }

        /// The user chose Move to Trash. Files that move are done; a failure keeps its offer so it can be retried or kept.
        /// A file that is already gone counts as moved, and one that changed since it was read is left alone and said so.
        func moveImportSourcesToTrash() {
            var remaining: [ImportSourceFile] = []
            let noticesBefore = importSession.notices.count
            for source in importSession.trashOffers {
                let access = source.url.startAccessingSecurityScopedResource()
                defer {
                    if access {
                        source.url.stopAccessingSecurityScopedResource()
                    }
                }
                do {
                    guard try MacImportSources.identity(of: source.url) == source.identity else {
                        importSession.notices.append(ImportCopy.notMovedChanged(source.name)); continue
                    }
                    try trashItem(source.url)
                } catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
                    continue
                } catch { remaining.append(source) }
            }
            importSession.trashOffers = remaining
            importSession.trashFailed = !remaining.isEmpty
            if remaining.isEmpty, importSession.notices.count == noticesBefore {
                resetImportSession(); importReviews = []; importing = false
            }
        }

        /// The user chose Keep File (or Done): the sheet closes and the files stay where they are.
        func keepImportSources() {
            resetImportSession(); importReviews = []; importing = false
        }

        private func reviewBytes(_ bytes: inout [UInt8], name: String) {
            importReviews.append(makeReview(&bytes, name: name))
            importing = true
        }

        /// Parses one payload in place and zeroes it; the caller passes uniquely owned storage so no second copy is made.
        private func makeReview(_ bytes: inout [UInt8], name: String) -> ImportReviewModel {
            defer { _ = bytes.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
            do {
                // The parser refuses an over-long name outright, which would leave nothing to rename. Parse under a
                // short stand-in and put the real name back, so review flags it as a name error the user can fix.
                let limit = ParseLimits.default.maximumNameCharacters
                let parsed = try parseWgQuick(&bytes, name: name.count > limit ? String(name.prefix(limit)) : name)
                let review = ImportReviewModel(parsed: consume parsed, existingProfiles: shell.profiles)
                review.name = name
                review.isRunning = { [weak shell] in shell?.isRunningTunnel($0) ?? false }
                return review
            } catch { return ImportReviewModel(parseError: error, name: name, existingProfiles: shell.profiles) }
        }
    }
#endif
