// SPDX-License-Identifier: MIT

// No platform guard: the iPhone and iPad review list uses the same ticks (SPEC 10).
import Foundation
import WGEXCore

/// Ticks of the several-tunnels review list (SPEC 6.2, DEC-110 item 21). Every review that can be imported starts ticked;
/// one with errors is never ticked and cannot be. On the Mac one whose key a saved tunnel already has starts unticked, so that
/// importing an export again does not add every tunnel twice: it is ticked by choosing Replace, or by hand. The reviews are held
/// by reference, so a recycled object address can never untick a new review; `prune` drops the ones that left the list.
@MainActor
public struct MacImportSelection {
    private var unticked: [ImportReviewModel.ID: ImportReviewModel] = [:]
    /// Ticked by hand although a saved tunnel has the key.
    private var kept: [ImportReviewModel.ID: ImportReviewModel] = [:]
    private let leavesOutSavedKeys: Bool

    public init(leavesOutSavedKeys: Bool = false) {
        self.leavesOutSavedKeys = leavesOutSavedKeys
    }

    public func isTicked(_ review: ImportReviewModel) -> Bool {
        guard review.canImport, unticked[review.id] == nil else { return false }
        return !leavesOutSavedKeys || !review.keyInUseElsewhere || kept[review.id] != nil
    }

    /// Ticking a review with errors does nothing.
    public mutating func set(_ review: ImportReviewModel, ticked: Bool) {
        guard review.canImport else { return }
        unticked[review.id] = nil
        kept[review.id] = nil
        if !ticked {
            unticked[review.id] = review
        } else if review.keyInUseElsewhere {
            // Only a tick made with the saved key in view counts: the saved tunnels may still be loading.
            kept[review.id] = review
        }
    }

    /// The reviews the Add button saves, in list order.
    public func ticked(in reviews: [ImportReviewModel]) -> [ImportReviewModel] {
        reviews.filter(isTicked)
    }

    /// "Add All" while every importable review is ticked, otherwise "Add" with the count.
    public func buttonTitle(in reviews: [ImportReviewModel]) -> String {
        Self.buttonTitle(ticked: ticked(in: reviews).count, in: reviews)
    }

    /// The same for a caller that has the ticked reviews already.
    package static func buttonTitle(ticked count: Int, in reviews: [ImportReviewModel]) -> String {
        count == reviews.count(where: \.canImport) ? MacStrings.addAll : MacStrings.addCount(count)
    }

    public mutating func prune(to reviews: [ImportReviewModel]) {
        let present = Set(reviews.map(\.id))
        unticked = unticked.filter { present.contains($0.key) }
        kept = kept.filter { present.contains($0.key) }
    }

    /// The row's endpoint: the first server's address and port, or Unavailable.
    public static func endpoint(_ review: ImportReviewModel) -> String {
        review.profile.peers.first?.endpoint.map(EndpointText.format) ?? MacStrings.unavailable
    }
}

/// What saving the ticked reviews, one after another in list order, does with each: the name it gets, the saved tunnel it
/// replaces, and whether an earlier one has its key. The list shows it and the save follows it, so the two cannot differ.
@MainActor
public struct ImportBatchPlan {
    public struct Item: Equatable {
        /// The name the tunnel is saved under: its own, or a numbered one when a saved tunnel or an earlier review has it.
        public let name: String
        /// The saved tunnel it replaces; nil when it is added, also when an earlier review already replaces that tunnel.
        public let replacing: UUID?
        /// The name of an earlier ticked review with the same key.
        public let sharesKeyWith: String?
    }

    private var items: [ObjectIdentifier: Item] = [:]

    public init(_ reviews: [ImportReviewModel], existing: [TunnelProfile], isTicked: (ImportReviewModel) -> Bool) {
        // The name of a replaced tunnel stays taken: its replacement may fail, and it then keeps that name.
        var taken = Set(existing.map { $0.name.lowercased() })
        var keys: [PublicKey: String] = [:]
        var replaced: Set<UUID> = []
        for review in reviews where review.canImport {
            let target = review.replacementTarget.flatMap { replaced.contains($0) ? nil : $0 }
            let ownName = target.flatMap { id in existing.first { $0.id == id }?.name.lowercased() }
            let name = ownName == review.name.lowercased() ? review.name
                : ImportRules.uniqueName(review.name, taken: taken, suffixed: MacStrings.profileNameWithSuffix)
            let key = review.profile.interface.publicKey
            items[review.id] = Item(name: name, replacing: target, sharesKeyWith: keys[key])
            guard isTicked(review) else { continue }
            taken.insert(name.lowercased())
            if keys[key] == nil { keys[key] = name }
            if let target { replaced.insert(target) }
        }
    }

    /// Nil for a review that cannot be added now.
    public subscript(review: ImportReviewModel) -> Item? { items[review.id] }
}
