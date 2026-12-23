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

    /// The Files picker lands here, and through `openIncomingFile` Open In and the share sheet. The size is checked before any
    /// byte is read.
    func importFile(at url: URL) {
        defer { IOSImportSources.removeStagedCopy(url) }
        do {
            var data = try IOSImportSources.load(url)
            defer { data.resetBytes(in: 0 ..< data.count) }
            importFile(data, name: url.deletingPathExtension().lastPathComponent, isArchive: url.pathExtension.lowercased() == "zip")
        } catch IOSImportSources.Failure.tooLarge {
            refuseFile(IOSImportMessage.tooLarge)
        } catch {
            refuseFile(IOSImportMessage.unreadableFile)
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
        guard data.count <= IOSImportSources.maximumBytes else { operationMessage = IOSImportMessage.tooLarge; return }
        if isArchive || IOSImportSources.isArchive(data) {
            importArchive(data)
            return
        }
        guard data.count <= IOSImportSources.maximumConfigurationBytes else {
            operationMessage = IOSImportMessage.tooLarge; return
        }
        var bytes = Array(data)
        guard looksLikeConfigurationFile(bytes) else {
            wipe(&bytes); operationMessage = IOSImportMessage.notConfiguration; return
        }
        reviewQueue = [makeReview(&bytes, name: Self.reviewName(name))]
        reviewPublished()
    }

    /// A file that could not be taken. During a save its message waits as the file would have.
    private func refuseFile(_ message: String) {
        guard !heldImports.saving else { heldImports.items.append(.refused(message)); return }
        beginImport()
        operationMessage = message
    }

    /// Opens the next file that arrived during a save, once nothing else is under way.
    func openHeldImport() {
        guard !isBusy, reviewQueue.isEmpty, !heldImports.items.isEmpty else { return }
        switch heldImports.items.removeFirst() {
        case .file(var data, name: let name, isArchive: let isArchive):
            defer { data.resetBytes(in: 0 ..< data.count) }
            importFile(data, name: name, isArchive: isArchive)
        case let .refused(message):
            refuseFile(message)
        }
        if review == nil { refusedFile = operationMessage }
    }

    /// Every configuration in the archive gets its own review; the archive is refused whole when it cannot be read.
    private func importArchive(_ data: Data) {
        var staged: [ImportReviewModel] = []
        do {
            let skipped = try IOSImportSources.scan(data) { name, bytes in
                staged.append(makeReview(&bytes, name: Self.reviewName(name)))
            }
            reviewQueue = staged
            importSkipped = ImportSkipped.listing(skipped, archive: nil, reason: ImportCopy.notAConfFile)
            reviewPublished()
        } catch IOSImportSources.Failure.tooLarge {
            operationMessage = IOSImportMessage.tooLarge
        } catch { operationMessage = IOSImportMessage.badArchive }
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
            profile: profile, featureFlags: featureFlags, publicKeysInUse: Set(profiles.map(\.interface.publicKey)), isScratch: true,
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
        guard let review, !isBusy else { return }
        finishReview(review)
        operationMessage = nil
    }

    /// Drops every review. A save that has begun runs to its end and still reports on its own review, so nothing changes under it.
    func cancelImport() {
        guard !heldImports.saving else { return }
        noteLeftOut()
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

    /// Clears the last import for a new one. The reviews it drops, as when a second file is opened, were not added.
    private func beginImport() {
        noteLeftOut()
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
            profile.onDemand = onDemand
            profile.protection = newTunnelProtection
            // The parser blocks IPv6 only for a full IPv4-only tunnel; a split tunnel leaves it alone.
            profile.protection.ipv6Policy = parsed.profile.protection.ipv6Policy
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
