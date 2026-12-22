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

    internal static func leftOut(_ files: Int) -> String {
        "WGEX reads at most \(maximumFiles) files and \(maximumReviews.formatted()) tunnels at once. "
            + (files == 1 ? "1 file was left out." : "\(files) files were left out.") + " Add the rest in another round."
    }
}

internal extension AppModel {
    // MARK: Sources

    /// Paste: the text becomes a review named "Imported profile".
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

    /// Open In and the share sheet land here, one file at a time.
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
        beginImport()
        var reviews: [ImportReviewModel] = []
        var skipped: [ImportSkipped] = []
        var refusal: String?
        var leftOut = 0
        for (index, url) in urls.enumerated() {
            defer {
                IOSImportSources.removeStagedCopy(url)
                if copies.contains(url) { IOSImportSources.removeDroppedCopy(url) }
            }
            guard index < IOSImportMessage.maximumFiles else { leftOut += 1; continue }
            let name = url.deletingPathExtension().lastPathComponent
            do {
                // What the item is is looked at before it is read, without following a link, and again after.
                let before = try? IOSImportSources.inspect(url)
                var data = try IOSImportSources.load(url)
                defer { data.resetBytes(in: 0 ..< data.count) }
                IOSImportSources.noteRead(url)
                let after = try? IOSImportSources.inspect(url)
                let read = try readReviews(
                    data, name: name, isArchive: url.pathExtension.lowercased() == "zip",
                    capacity: IOSImportMessage.maximumReviews - reviews.count,
                )
                // A staged copy is already gone; only a file the person chose is tracked for the deletion offer.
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
                leftOut += 1
            } catch let failure as ImportRefusal {
                refusal = refusal ?? failure.message
            } catch IOSImportSources.Failure.tooLarge {
                refusal = refusal ?? IOSImportMessage.tooLarge
            } catch {
                refusal = refusal ?? IOSImportMessage.unreadableFile
            }
        }
        reviewQueue = reviews
        importSkipped = skipped
        operationMessage = leftOut > 0 ? IOSImportMessage.leftOut(leftOut) : refusal
        reviewPublished()
    }

    /// Injected-bytes entry point for a `.conf` or `.zip`. A ZIP is recognised by its extension or its signature.
    func importFile(_ data: Data, name: String, isArchive: Bool) {
        beginImport()
        do {
            let read = try readReviews(data, name: name, isArchive: isArchive, capacity: IOSImportMessage.maximumReviews)
            reviewQueue = read.reviews
            importSkipped = ImportSkipped.listing(read.skipped, archive: nil, reason: ImportCopy.notAConfFile)
            reviewPublished()
        } catch let failure as ImportRefusal {
            operationMessage = failure.message
        } catch { operationMessage = IOSImportMessage.unreadableFile }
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

    /// What a new tunnel starts with: the onboarding choice before any tunnel exists, otherwise the default. The shared
    /// `protection` mirrors the selected tunnel, so copying it would hand that tunnel's policy to the new one.
    var newTunnelProtection: ProtectionPolicy {
        profiles.isEmpty ? protection : ProtectionPolicy(ipv6Policy: .tunnel)
    }

    /// An empty editor with a generated key pair; the first save adds the profile.
    func createFromScratch() {
        beginImport()
        var profile = TunnelProfile(name: "New tunnel")
        profile.onDemand = onDemand
        profile.protection = newTunnelProtection
        let model = ProfileEditorModel(profile: profile, featureFlags: featureFlags, isScratch: true)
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
            operationMessage = "The example profile is only available in test builds."
        #endif
    }

    // MARK: Review queue

    /// Every review still waiting, the current one first, for the ticked list of a zip import.
    var pendingReviews: [ImportReviewModel] {
        reviewQueue
    }

    /// Drops the current review (a refused entry, or one the user does not want) and moves on to the next.
    func skipReview() {
        guard !reviewQueue.isEmpty, !isBusy else { return }
        advanceReview()
        operationMessage = nil
    }

    func cancelImport() {
        picked.reset()
        cancelSwitch()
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
            prepared = try ProfileEditorModel(profile: profile.droppingSenderProtection(), secrets: secrets, featureFlags: featureFlags)
        }
        guard let prepared else { return }
        await commitImport(prepared, connect: false, source: review)
    }

    func importReviewed(_ profile: TunnelProfile, secrets: borrowing ParsedSecrets, connect: Bool) throws {
        guard !isBusy else { throw TunnelError.cancelled }
        let prepared = try ProfileEditorModel(profile: profile.droppingSenderProtection(), secrets: secrets, featureFlags: featureFlags)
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

    /// Removes the finished review; later reviews see the profiles saved so far, so name and key clashes follow the review rules.
    func advanceReview() {
        if !reviewQueue.isEmpty {
            reviewQueue.removeFirst()
        }
        for pending in reviewQueue {
            pending.existingProfiles = profiles
        }
        if reviewQueue.isEmpty {
            importSkipped = []
            offerPickedFiles()
        }
        importDiagnostics = review?.diagnostics ?? []
    }

    // MARK: Helpers

    static let defaultImportName = "Imported profile"

    /// A file or entry name becomes the profile name, limited to what the parser accepts.
    static func reviewName(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return defaultImportName }
        return String(trimmed.prefix(ParseLimits.default.maximumNameCharacters))
    }

    func beginImport() {
        picked.reset()
        cancelSwitch()
        importOutcome = nil
        reviewQueue = []
        importSkipped = []
        importDiagnostics = []
        operationMessage = nil
    }

    func reviewPublished() {
        importDiagnostics = review?.diagnostics ?? []
    }

    /// `looksLikeConfiguration` for a file: one with a UTF-16 byte-order mark is looked at as the text it stands for, as inside a
    /// ZIP. The decoded copy is wiped at once; the parser decodes the original itself.
    private func looksLikeConfigurationFile(_ bytes: [UInt8]) -> Bool {
        guard var decoded = configurationUTF8(fromUTF16: bytes) else { return IOSImportSources.looksLikeConfiguration(bytes) }
        defer { wipe(&decoded) }
        return IOSImportSources.looksLikeConfiguration(decoded)
    }

    func wipe(_ bytes: inout [UInt8]) {
        _ = bytes.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
    }

    /// Parses one payload in place and wipes it. The caller passes uniquely owned storage so no second copy is made.
    func makeReview(_ bytes: inout [UInt8], name: String) -> ImportReviewModel {
        defer { wipe(&bytes) }
        do {
            let parsed = try parseWgQuick(&bytes, name: name)
            var profile = parsed.profile
            profile.onDemand = onDemand
            profile.protection = newTunnelProtection
            if !profile.interface.addresses.contains(where: \.isIPv6) {
                profile.protection.ipv6Policy = .blockOutside
            }
            setFailover(&profile)
            let reviewed = try ParsedConfiguration(
                profile: profile,
                diagnostics: parsed.diagnostics.filter { $0.code != .ipv6PolicyRequired },
                secrets: ProfileComposition.copySecrets(parsed.secrets),
                original: parsed.original,
            )
            return ImportReviewModel(parsed: reviewed, existingProfiles: profiles)
        } catch let error as ConfigParseError {
            return ImportReviewModel(parseError: error, name: name, existingProfiles: profiles)
        } catch {
            return ImportReviewModel(parseError: error, name: name, existingProfiles: profiles)
        }
    }
}
