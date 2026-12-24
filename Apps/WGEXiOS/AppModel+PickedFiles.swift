// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Observation
import WGEXCore
import WGEXUI

/// The files the person picked or dropped, and the offer to delete them once their tunnels are added. A file from the official
/// app's export holds every private key in plain text, so it is never deleted without that answer.
@MainActor @Observable
internal final class PickedFileState {
    /// What the Add sheet shows after the last review; nil while nothing is offered.
    internal var offer: IOSPickedFileOffer?
    @ObservationIgnored internal var sources: [ImportSourceFile] = []
    /// The files `offer.names` stands for, in the same order.
    @ObservationIgnored internal var offered: [ImportSourceFile] = []
    /// The picked file each saved tunnel came from, so a later import that overwrites it is noticed.
    @ObservationIgnored internal var savedFrom: [UUID: UUID] = [:]
    /// Files the person unticked on the answer screen: they stay where they are.
    @ObservationIgnored internal var unticked: Set<UUID> = []
    /// Removes one file: the system's trash where the file has one, else deletes it. Tests substitute it.
    @ObservationIgnored internal var remove: @Sendable (URL) throws -> Void = PickedFileState.trashOrDelete

    internal init() {}

    internal func reset() {
        offer = nil; sources = []; offered = []; savedFrom = [:]; unticked = []
    }

    internal nonisolated static func trashOrDelete(_ url: URL) throws {
        do { try FileManager.default.trashItem(at: url, resultingItemURL: nil) }
        catch { try FileManager.default.removeItem(at: url) }
    }
}

internal extension AppModel {
    var pickedFileOffer: IOSPickedFileOffer? { picked.offer }

    /// Remembers a picked file and the reviews it produced, so it can be offered for deletion once all of them are added. Only
    /// the person's own original is ever offered: `before` and `after` are what the item was when it was looked at before the read
    /// and after it (no link followed); a link, an item that changed in between, or a file that is only a copy (`isOriginal` false:
    /// a drop that could not be opened in place) has no identity and is named instead of offered.
    func trackPickedFile(
        _ url: URL, reviews: [ImportReviewModel], otherEntries: Int,
        before: IOSImportSources.Inspection?, after: IOSImportSources.Inspection?, isOriginal: Bool = true,
    ) {
        var source = ImportSourceFile(url: url)
        source.expected = reviews.count
        source.otherEntries = otherEntries
        source.removedKeyMaterial = reviews.contains(where: \.removedKeyMaterialHook)
        source.isLink = before?.isLink ?? false || after?.isLink ?? false
        source.identity = isOriginal && !source.isLink && before == after ? before?.identity : nil
        for review in reviews { review.sourceID = source.id }
        picked.sources.append(source)
    }

    /// A tunnel from `review` was saved under `id`. A tunnel that overwrote one an earlier file had added means that file no
    /// longer has its configuration in the app, so that file is never offered for deletion.
    func noteAdded(_ review: ImportReviewModel, as id: UUID) {
        let sourceID = review.sourceID
        let index = sourceID.flatMap { sid in picked.sources.firstIndex { $0.id == sid } }
        if let index { picked.sources[index].added += 1 }
        if let owner = picked.savedFrom[id], let ownerIndex = picked.sources.firstIndex(where: { $0.id == owner }) {
            let otherFile = index.map { picked.sources[ownerIndex].url != picked.sources[$0].url } ?? true
            if owner == sourceID || otherFile { picked.sources[ownerIndex].replaced = true }
        }
        picked.savedFrom[id] = index == nil ? nil : sourceID
    }

    /// After the last review: files whose tunnels were all added are offered for deletion; one that is not offerable is
    /// named, so the person knows to deal with it in Files. Nothing is removed until the person answers.
    func offerPickedFiles() {
        var offered: [ImportSourceFile] = []
        var notices: [String] = []
        for source in picked.sources where source.fullyAdded {
            if source.offerable {
                if !offered.contains(where: { $0.url == source.url }) { offered.append(source) }
            } else if source.otherEntries == 0, !source.replaced, !source.removedKeyMaterial {
                // Nothing else is wrong with it: WGEX is not sure it is the person's own file.
                notices.append(PlatformStrings.pickedFileNotOriginal(source.name))
            } else {
                notices.append(PlatformStrings.pickedFileNotOffered(source.name))
            }
        }
        picked.offered = offered
        picked.unticked = []
        publishPickedOffer(notices: notices, failed: false)
    }

    /// The Add sheet's answer screen from what is offered now; nil when nothing is offered and nothing is to be said.
    private func publishPickedOffer(notices: [String], failed: Bool) {
        let files = picked.offered.map {
            IOSPickedFileOffer.File(id: $0.id, name: $0.name, isTicked: !picked.unticked.contains($0.id))
        }
        picked.offer = files.isEmpty && notices.isEmpty ? nil : IOSPickedFileOffer(files: files, notices: notices, failed: failed)
    }

    /// Ticks or unticks one offered file.
    func setPickedFile(_ id: UUID, ticked: Bool) {
        guard let offer = picked.offer, offer.files.contains(where: { $0.id == id }) else { return }
        if ticked { picked.unticked.remove(id) } else { picked.unticked.insert(id) }
        publishPickedOffer(notices: offer.notices, failed: offer.failed)
    }

    /// Delete File, or Delete Selected: each ticked file is looked at again, without following a link, and removed only if it is
    /// still the ordinary file WGEX read. One that changed or turned into a link is left alone and named; one that is already
    /// gone is said to be gone, not counted as deleted; one that cannot be removed stays offered with the hint to delete it in
    /// Files. An unticked file is left where it is.
    func deletePickedFiles() {
        var remaining: [ImportSourceFile] = []
        let before = picked.offer?.notices ?? []
        var notices = before
        for source in picked.offered where !picked.unticked.contains(source.id) {
            let access = source.url.startAccessingSecurityScopedResource()
            defer {
                if access {
                    source.url.stopAccessingSecurityScopedResource()
                }
            }
            do {
                let now = try IOSImportSources.inspect(source.url)
                guard !now.isLink, now.identity != nil, now.identity == source.identity else {
                    notices.append(PlatformStrings.pickedFileChanged(source.name)); continue
                }
                try picked.remove(source.url)
            } catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
                notices.append(PlatformStrings.pickedFileGone(source.name))
            } catch { remaining.append(source) }
        }
        picked.offered = remaining
        picked.unticked = []
        if remaining.isEmpty, notices == before {
            picked.reset()
        } else {
            publishPickedOffer(notices: notices, failed: !remaining.isEmpty)
        }
    }

    /// Keep File (or Done): the files stay where they are.
    func keepPickedFiles() {
        picked.reset()
    }
}
