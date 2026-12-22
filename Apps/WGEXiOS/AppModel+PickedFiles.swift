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
    /// Removes one file: the system's trash where the file has one, else deletes it. Tests substitute it.
    @ObservationIgnored internal var remove: @Sendable (URL) throws -> Void = PickedFileState.trashOrDelete

    internal init() {}

    internal func reset() {
        offer = nil; sources = []; offered = []; savedFrom = [:]
    }

    internal nonisolated static func trashOrDelete(_ url: URL) throws {
        do { try FileManager.default.trashItem(at: url, resultingItemURL: nil) }
        catch { try FileManager.default.removeItem(at: url) }
    }
}

internal extension AppModel {
    var pickedFileOffer: IOSPickedFileOffer? { picked.offer }

    /// Remembers a picked file and the reviews it produced, so it can be offered for deletion once all of them are added.
    func trackPickedFile(_ url: URL, reviews: [ImportReviewModel], otherEntries: Int) {
        var source = ImportSourceFile(url: url)
        source.expected = reviews.count
        source.otherEntries = otherEntries
        source.removedKeyMaterial = reviews.contains(where: \.removedKeyMaterialHook)
        source.identity = try? IOSImportSources.identity(of: url)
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
        var names: [String] = []
        var offered: [ImportSourceFile] = []
        var notices: [String] = []
        for source in picked.sources where source.fullyAdded {
            if source.offerable {
                if !offered.contains(where: { $0.url == source.url }) { offered.append(source); names.append(source.name) }
            } else {
                notices.append(PlatformStrings.pickedFileNotOffered(source.name))
            }
        }
        picked.offered = offered
        picked.offer = names.isEmpty && notices.isEmpty ? nil : IOSPickedFileOffer(names: names, notices: notices)
    }

    /// Delete File: each offered file is removed; one that changed since it was read is left alone and said so, one that is
    /// already gone counts as removed, and one that cannot be removed stays offered with the hint to delete it in Files.
    func deletePickedFiles() {
        var remaining: [ImportSourceFile] = []
        var notices = picked.offer?.notices ?? []
        for source in picked.offered {
            let access = source.url.startAccessingSecurityScopedResource()
            defer {
                if access {
                    source.url.stopAccessingSecurityScopedResource()
                }
            }
            do {
                guard try IOSImportSources.identity(of: source.url) == source.identity else {
                    notices.append(PlatformStrings.pickedFileNotOffered(source.name)); continue
                }
                try picked.remove(source.url)
            } catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
                continue
            } catch { remaining.append(source) }
        }
        picked.offered = remaining
        if remaining.isEmpty, notices == (picked.offer?.notices ?? []) {
            picked.reset()
        } else {
            picked.offer = IOSPickedFileOffer(names: remaining.map(\.name), notices: notices, failed: !remaining.isEmpty)
        }
    }

    /// Keep File (or Done): the files stay where they are.
    func keepPickedFiles() {
        picked.reset()
    }
}
