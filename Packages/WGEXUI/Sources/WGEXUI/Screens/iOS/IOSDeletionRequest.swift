// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// One named deletion decision, shared by the detail page, a swipe and list editing.
public struct IOSDeletionRequest: Equatable, Sendable, Identifiable {
    public let id = UUID()
    public let profileIDs: [UUID]
    public let names: [String]
    /// Names of the tunnels in the request that are on or on their way up; deleting them stops them first.
    public let runningNames: [String]

    public init(profiles: [TunnelProfile], runningIDs: Set<UUID>) {
        profileIDs = profiles.map(\.id)
        names = profiles.map(\.name)
        runningNames = profiles.filter { runningIDs.contains($0.id) }.map(\.name)
    }

    public var isEmpty: Bool {
        profileIDs.isEmpty
    }

    public var title: String {
        names.count == 1 ? MacStrings.deleteTunnelTitle(names[0]) : "Delete \(names.count) tunnels?"
    }

    public var message: String {
        guard let first = runningNames.first else { return MacStrings.deleteCannotBeUndone }
        let stopping = runningNames.count == 1
            ? MacStrings.tunnelWillBeDeactivatedFirst(first)
            : "\(runningNames.map { "“\($0)”" }.joined(separator: ", ")) are active. They will be deactivated first."
        return MacStrings.deleteCannotBeUndone + " " + stopping
    }

    public var confirmTitle: String {
        names.count == 1 ? MacStrings.deleteAction : "Delete \(names.count) Tunnels"
    }

    /// The message shown when the deletion fails; the item stays in the list.
    public static func failureMessage(names: [String], reason: String) -> String {
        let subject = names.count == 1 ? "“\(names[0])”" : "\(names.count) tunnels"
        return "\(subject) could not be deleted: \(reason) \(names.count == 1 ? "It is" : "They are") still in the list."
    }
}

/// A stored tunnel whose document this version cannot read: named on the first screen so that it is not lost from sight, never
/// started from here, and kept until the person deletes it.
public struct IOSUnreadableTunnel: Equatable, Sendable, Identifiable {
    public let id: UUID
    /// The name, when the document's text still holds one.
    public let name: String?

    public init(id: UUID, name: String?) {
        self.id = id; self.name = name
    }

    public var title: String {
        name ?? PlatformStrings.unreadableTunnelTitle
    }
}

/// The row that takes over when the selected tunnel is deleted.
public enum IOSSelectionRecovery {
    /// The profile now at the removed one's position (or the last one), nil when the list is empty or the selection survived.
    public static func replacement(removed: UUID, oldIDs: [UUID], newIDs: [UUID]) -> UUID? {
        guard !newIDs.isEmpty, !newIDs.contains(removed) else { return nil }
        guard let index = oldIDs.firstIndex(of: removed) else { return newIDs.first }
        // Survivors after the removed row, then before it, nearest first.
        let after = oldIDs[(index + 1)...].first { newIDs.contains($0) }
        let before = oldIDs[..<index].last { newIDs.contains($0) }
        return after ?? before ?? newIDs.first
    }
}
