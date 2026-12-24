// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXAppComposition
import WGEXCore
import WGEXProfileStore
import WGEXUI
#if DEBUG || WGEX_LAB_BUILD
    import WGEXTesting
#endif

/// An archive whose tunnels would take the one import over its limit of reviews.
private nonisolated struct ImportOverLimit: Error {}

/// A source that was refused, with the fixed copy that says why.
private nonisolated struct ImportRefusal: Error {
    let message: String
    init(_ message: String) { self.message = message }
}

/// Fixed, payload-free copy for every refused source. No message carries a name, a path or configuration text.
internal nonisolated enum IOSImportMessage {
    internal static let notConfiguration = "That is not a WireGuard configuration."
    internal static let notQRConfiguration = "That QR code is not a WireGuard configuration."
    internal static let tooLarge = "That file is too large to import."
    internal static let unreadableFile = "That file could not be read."
    internal static let badArchive = "That archive could not be read. Choose a ZIP of .conf files."
    internal static let cameraDenied = "Camera access is off. Allow WGEX to use the camera in Settings, or add the tunnel another way."
    internal static let cameraUnavailable = "No camera is available on this device."
    internal static let unreadableCode = "That code could not be read. Hold the camera steady and try again."

    /// One pick or drop: the most files read, and the most tunnels left to review in all. The rest is refused, with a count.
    internal static let maximumFiles = 64
    internal static let maximumReviews = 1024

    /// The reason listed beside each file a pick left out.
    internal static let overLimit = "Left out: too much at once. Add it in another round."

    internal static func leftOut(_ files: Int) -> String {
        "WGEX reads at most \(maximumFiles) files and \(maximumReviews.formatted()) tunnels at once. "
            + (files == 1 ? "1 file was left out." : "\(files) files were left out.") + " Add the rest in another round."
    }
}

internal extension AppModel {
    // MARK: Sources

    /// Paste: the text becomes a review named "Imported tunnel".
    func prepareImport(_ text: String) {
        var bytes = Array(text.utf8)
        beginImport()
        guard bytes.count <= IOSImportSources.maximumConfigurationBytes else {
            wipe(&bytes); operationMessage = IOSImportMessage.tooLarge; return
        }
        reviewQueue = [makeReview(&bytes, name: Self.defaultImportName)]
        reviewPublished()
    }

    /// A scanned QR payload. Anything without an interface section is refused with its own message.
    func prepareScannedCode(_ payload: String) {
        var bytes = Array(payload.utf8)
        beginImport()
        guard IOSImportSources.looksLikeConfiguration(bytes) else {
            wipe(&bytes); operationMessage = IOSImportMessage.notQRConfiguration; return
        }
        guard bytes.count <= IOSImportSources.maximumConfigurationBytes else {
            wipe(&bytes); operationMessage = IOSImportMessage.tooLarge; return
        }
        reviewQueue = [makeReview(&bytes, name: Self.defaultImportName)]
        reviewPublished()
    }

    /// A scanner that could not deliver a payload shows its own plain message and never starts a review.
    func reportScanFailure(_ failure: IOSScanFailure) {
        beginImport()
        switch failure {
        case .cameraDenied: operationMessage = IOSImportMessage.cameraDenied
        case .cameraUnavailable: operationMessage = IOSImportMessage.cameraUnavailable
        case .unreadable: operationMessage = IOSImportMessage.unreadableCode
        }
    }

    /// Open In and the share sheet land here through `openIncomingFile`, one file at a time.
    func importFile(at url: URL) {
        importFiles(at: [url])
    }

    /// The Files picker (several files at once) and a drop on the tunnel list or the Bring tunnels step land here: every file
    /// is read, its reviews join one queue in the order given, and a file that cannot be read says so without ending the rest.
    /// The size is checked before any byte is read. At most 64 files and 1,024 reviews in all are taken; the rest is left out
    /// with one fixed message. The reading stays on the main actor: the reviews are built by main-actor code while an archive
    /// is scanned, so moving it off would be a redesign of the import path.
    func importFiles(at urls: [URL]) {
        importFiles(at: urls, copies: [])
    }

    /// A drop: a copy the system handed over in place of the original is read and removed at once, and never offered.
    func importDroppedFiles(_ files: [IOSDroppedFile]) {
        importFiles(at: files.map(\.url), copies: Set(files.filter { !$0.isOriginal }.map(\.url)))
    }

    private func importFiles(at urls: [URL], copies: Set<URL>) {
        // While an import is being saved the files wait for `openHeldImport`; a file that waited is never offered for deletion.
        guard !heldImports.saving else {
            for url in urls {
                holdFile(at: url, isCopy: copies.contains(url))
            }
            return
        }
        beginImport()
        var reviews: [ImportReviewModel] = []
        var skipped: [ImportSkipped] = []
        var refusal: String?
        var unread: [ImportSkipped] = []
        var overLimit: [String] = []
        for (index, url) in urls.enumerated() {
            defer { removeOwnCopies(url, isCopy: copies.contains(url)) }
            guard index < IOSImportMessage.maximumFiles else { overLimit.append(Self.fileName(url)); continue }
            do {
                // What the item is is looked at before it is read, without following a link, and again after.
                let before = try? IOSImportSources.inspect(url)
                var data = try IOSImportSources.load(url)
                defer { data.resetBytes(in: 0 ..< data.count) }
                IOSImportSources.noteRead(url)
                let after = try? IOSImportSources.inspect(url)
                let read = try readReviews(
                    data, name: url.deletingPathExtension().lastPathComponent, isArchive: url.pathExtension.lowercased() == "zip",
                    capacity: IOSImportMessage.maximumReviews - reviews.count,
                )
                // A staged copy is removed here; only a file the person chose is tracked for the deletion offer.
                if !IOSImportSources.isStaged(url) {
                    trackPickedFile(
                        url, reviews: read.reviews, otherEntries: read.skipped.count,
                        before: before, after: after, isOriginal: !copies.contains(url),
                    )
                }
                reviews += read.reviews
                skipped += ImportSkipped.listing(
                    read.skipped, archive: urls.count > 1 ? url.lastPathComponent : nil, reason: ImportCopy.notAConfFile,
                )
            } catch is ImportOverLimit {
                overLimit.append(Self.fileName(url))
            } catch {
                let message = Self.refusalMessage(error)
                refusal = refusal ?? message
                unread.append(ImportSkipped(name: Self.fileName(url), reason: message))
            }
        }
        reviewQueue = reviews
        importSkipped = skipped + unread
            + ImportSkipped.listing(overLimit, archive: nil, reason: IOSImportMessage.overLimit)
        noteUnread(unread.map(\.name) + overLimit)
        operationMessage = overLimit.isEmpty ? refusal : IOSImportMessage.leftOut(overLimit.count)
        reviewPublished()
    }

    /// Reads a file that arrived during a save and keeps its bytes, or why it was refused, for its turn.
    private func holdFile(at url: URL, isCopy: Bool) {
        defer { removeOwnCopies(url, isCopy: isCopy) }
        do {
            var data = try IOSImportSources.load(url)
            defer { data.resetBytes(in: 0 ..< data.count) }
            importFile(data, name: url.deletingPathExtension().lastPathComponent, isArchive: url.pathExtension.lowercased() == "zip")
        } catch {
            refuseFile(Self.fileName(url), Self.refusalMessage(error))
        }
    }

    /// The name a file that was not taken is listed by: the name its tunnel would have had, so adding it later clears it.
    private static func fileName(_ url: URL) -> String {
        reviewName(ZipArchiveReader.displayText(url.deletingPathExtension().lastPathComponent))
    }

    private func noteRefused(_ name: String, _ message: String) {
        importSkipped = [ImportSkipped(name: name, reason: message)]
        noteUnread([name])
        operationMessage = message
    }

    private func removeOwnCopies(_ url: URL, isCopy: Bool) {
        IOSImportSources.removeStagedCopy(url)
        if isCopy { IOSImportSources.removeDroppedCopy(url) }
    }

    private static func refusalMessage(_ error: any Error) -> String {
        switch error {
        case let refusal as ImportRefusal: refusal.message
        case IOSImportSources.Failure.tooLarge: IOSImportMessage.tooLarge
        default: IOSImportMessage.unreadableFile
        }
    }

    /// Open In, the share sheet and Files. A refused file has no review to open, so its reason is kept for an alert. During a
    /// save the file only waits: `openHeldImport` then says what became of it.
    func openIncomingFile(at url: URL) {
        importFile(at: url)
        if review == nil, !heldImports.saving { refusedFile = operationMessage }
    }

    func dismissRefusedFile() {
        if operationMessage == refusedFile { operationMessage = nil }
        refusedFile = nil
    }

    /// Injected-bytes entry point for a `.conf` or `.zip`. A ZIP is recognised by its extension or its signature.
    /// While an import is being saved the file waits for `openHeldImport`.
    func importFile(_ data: Data, name: String, isArchive: Bool) {
        guard !heldImports.saving else {
            heldImports.items.append(.file(data, name: name, isArchive: isArchive)); return
        }
        beginImport()
        do {
            let read = try readReviews(data, name: name, isArchive: isArchive, capacity: IOSImportMessage.maximumReviews)
            reviewQueue = read.reviews
            importSkipped = ImportSkipped.listing(read.skipped, archive: nil, reason: ImportCopy.notAConfFile)
            reviewPublished()
        } catch is ImportOverLimit {
            noteRefused(Self.reviewName(name), IOSImportMessage.tooLarge)
        } catch { noteRefused(Self.reviewName(name), Self.refusalMessage(error)) }
    }

    /// One configuration, or every configuration in an archive (each its own review); the archive is refused whole when it
    /// cannot be read. Returns the archive paths of the files that are not tunnels.
    private func readReviews(
        _ data: Data, name: String, isArchive: Bool, capacity: Int,
    ) throws -> (reviews: [ImportReviewModel], skipped: [String]) {
        guard capacity > 0 else { throw ImportOverLimit() }
        guard data.count <= IOSImportSources.maximumBytes else { throw ImportRefusal(IOSImportMessage.tooLarge) }
        if isArchive || IOSImportSources.isArchive(data) {
            var staged: [ImportReviewModel] = []
            do {
                let skipped = try IOSImportSources.scan(data) { entry, bytes in
                    // The whole archive is left out, never half of it: the one that would pass the limit stops the scan.
                    guard staged.count < capacity else { throw ImportOverLimit() }
                    staged.append(makeReview(&bytes, name: Self.reviewName(entry)))
                }
                return (staged, skipped)
            } catch let over as ImportOverLimit {
                throw over
            } catch IOSImportSources.Failure.tooLarge {
                throw ImportRefusal(IOSImportMessage.tooLarge)
            } catch { throw ImportRefusal(IOSImportMessage.badArchive) }
        }
        guard data.count <= IOSImportSources.maximumConfigurationBytes else { throw ImportRefusal(IOSImportMessage.tooLarge) }
        var bytes = Array(data)
        guard looksLikeConfigurationFile(bytes) else {
            wipe(&bytes); throw ImportRefusal(IOSImportMessage.notConfiguration)
        }
        return ([makeReview(&bytes, name: Self.reviewName(name))], [])
    }

    /// A file that could not be taken. During a save its message waits as the file would have.
    private func refuseFile(_ name: String, _ message: String) {
        guard !heldImports.saving else { heldImports.items.append(.refused(name: name, message)); return }
        beginImport()
        noteRefused(name, message)
    }

    /// Opens the next file that arrived during a save, once nothing else is under way.
    func openHeldImport() {
        guard !isBusy, reviewQueue.isEmpty, !heldImports.items.isEmpty else { return }
        switch heldImports.items.removeFirst() {
        case .file(var data, name: let name, isArchive: let isArchive):
            defer { data.resetBytes(in: 0 ..< data.count) }
            importFile(data, name: name, isArchive: isArchive)
        case let .refused(name, message):
            refuseFile(name, message)
        }
        if review == nil { refusedFile = operationMessage }
    }

    /// What a new tunnel starts with: a choice made before any tunnel is stored, otherwise the default. The shared `protection`
    /// mirrors the selected tunnel, so copying it would hand that tunnel's policy to the new one. Deleting the last tunnel
    /// sets it back to the default (`deleteProfiles`).
    private var newTunnelProtection: ProtectionPolicy {
        profiles.isEmpty && unreadableTunnels.isEmpty ? protection : Self.defaultProtection
    }

    static let defaultProtection = ProtectionPolicy(ipv6Policy: .tunnel)

    /// An empty editor with a generated key pair; the first save adds the profile.
    func createFromScratch() {
        beginImport()
        var profile = TunnelProfile(name: "New tunnel")
        profile.onDemand = onDemand
        profile.protection = newTunnelProtection
        let model = ProfileEditorModel(
            profile: profile, publicKeysInUse: Set(profiles.map(\.interface.publicKey)), isScratch: true,
        )
        model.generateKeypair()
        guard !model.actionFailed else { operationMessage = "A key pair could not be generated. Try again."; return }
        editor = model
    }

    func prepareFixture() {
        #if DEBUG || WGEX_LAB_BUILD
            do {
                var bytes = try GeneratedFixture.configurationBytes()
                beginImport()
                reviewQueue = [makeReview(&bytes, name: Self.defaultImportName)]
                reviewPublished()
            } catch { operationMessage = "The example could not be generated." }
        #else
            operationMessage = "The example tunnel is only available in test builds."
        #endif
    }

    // MARK: Review queue

    /// Every review still waiting, the current one first, for the ticked list of a zip import.
    var pendingReviews: [ImportReviewModel] {
        reviewQueue
    }

    /// Drops the current review (a refused entry, or one the user does not want) and moves on to the next.
    func skipReview() {
        guard let review, !isBusy else { return }
        finishReview(review)
        operationMessage = nil
    }

    /// Drops every review. A save that has begun runs to its end and still reports on its own review, so nothing changes under it.
    func cancelImport() {
        guard !heldImports.saving else { return }
        noteLeftOut()
        picked.reset()
        cancelSwitch()
        refusedFile = nil
        importOutcome = nil
        reviewQueue = []
        importSkipped = []
        importDiagnostics = []
        operationMessage = nil
    }

    func confirmImport() async {
        guard let review, review.canImport, !isBusy else { return }
        var prepared: ProfileEditorModel?
        review.confirm { profile, secrets in
            prepared = try ProfileEditorModel(profile: profile.droppingSenderProtection(), secrets: secrets, allowsIncomplete: true)
        }
        guard let prepared else { return }
        await commitImport(prepared, connect: false, source: review)
    }

    func importReviewed(_ profile: TunnelProfile, secrets: borrowing ParsedSecrets, connect: Bool) throws {
        guard !isBusy else { throw TunnelError.cancelled }
        let prepared = try ProfileEditorModel(profile: profile.droppingSenderProtection(), secrets: secrets, allowsIncomplete: true)
        // A tunnel that is not finished is only ever added: it has nothing to connect.
        let connect = connect && profile.isComplete
        // Add and Activate replaces a running connection only after the person has been told which one.
        if connect, let running = activeProfileID, isTunnelOn(running), let current = profiles.first(where: { $0.id == running }) {
            stagedSwitch = prepared
            stagedSwitchReview = review
            switchRequest = IOSSwitchRequest(runningName: current.name, incomingName: profile.name)
            return
        }
        let source = review
        Task { await commitImport(prepared, connect: connect, source: source) }
    }

    /// Every waiting review compares with the tunnels listed now, so name and key clashes follow the review rules.
    func refreshPendingReviews() {
        for pending in reviewQueue {
            pending.existingProfiles = profiles
        }
    }

    /// Removes the finished review, whatever its place in the queue; later reviews see the profiles saved so far.
    func finishReview(_ finished: ImportReviewModel?) {
        reviewQueue.removeAll { $0 === finished }
        refreshPendingReviews()
        if reviewQueue.isEmpty {
            importSkipped = []
            offerPickedFiles()
        }
        importDiagnostics = review?.diagnostics ?? []
    }

    // MARK: Helpers

    static let defaultImportName = "Imported tunnel"

    /// A file or entry name becomes the profile name, limited to what the parser accepts.
    static func reviewName(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return defaultImportName }
        return String(trimmed.prefix(ParseLimits.default.maximumNameCharacters))
    }

    /// Clears the last import for a new one. The reviews it drops, as when a second file is opened, were not added.
    private func beginImport() {
        noteLeftOut()
        picked.reset()
        cancelSwitch()
        refusedFile = nil
        importOutcome = nil
        reviewQueue = []
        importSkipped = []
        importDiagnostics = []
        operationMessage = nil
    }

    private func reviewPublished() {
        importDiagnostics = review?.diagnostics ?? []
    }

    /// `looksLikeConfiguration` for a file: one with a UTF-16 byte-order mark is looked at as the text it stands for, as inside a
    /// ZIP. The decoded copy is wiped at once; the parser decodes the original itself.
    private func looksLikeConfigurationFile(_ bytes: [UInt8]) -> Bool {
        guard var decoded = configurationUTF8(fromUTF16: bytes) else { return IOSImportSources.looksLikeConfiguration(bytes) }
        defer { wipe(&decoded) }
        return IOSImportSources.looksLikeConfiguration(decoded)
    }

    private func wipe(_ bytes: inout [UInt8]) {
        _ = bytes.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
    }

    /// Parses one payload in place and wipes it. The caller passes uniquely owned storage so no second copy is made.
    private func makeReview(_ bytes: inout [UInt8], name: String) -> ImportReviewModel {
        defer { wipe(&bytes) }
        do {
            // Parsed under the parser's stand-in name: a name it would refuse is then an error in the review, where it can be edited.
            let parsed = try parseWgQuick(&bytes)
            var profile = parsed.profile
            profile.name = name
            // A tunnel that cannot run yet has no on-demand rules; its editor offers them once it is finished.
            profile.onDemand = profile.isComplete ? onDemand : .off
            profile.protection = newTunnelProtection
            // The app's defaults must not undo what the parser settled: a full IPv4-only tunnel blocks IPv6.
            profile.protection.ipv6Policy = parsed.profile.protection.ipv6Policy
            let reviewed = try ParsedConfiguration(
                profile: profile,
                diagnostics: parsed.diagnostics,
                secrets: ProfileComposition.copySecrets(parsed.secrets),
                original: parsed.original,
            )
            let review = ImportReviewModel(parsed: reviewed, existingProfiles: profiles)
            // A valid file that is not finished is offered with a warning and added as a tunnel to finish in the editor.
            review.admitsDrafts = true
            return review
        } catch let error as ConfigParseError {
            return ImportReviewModel(parseError: error, name: name, existingProfiles: profiles)
        } catch {
            return ImportReviewModel(parseError: error, name: name, existingProfiles: profiles)
        }
    }
}
