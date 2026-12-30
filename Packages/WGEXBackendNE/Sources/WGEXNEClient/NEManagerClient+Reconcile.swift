// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

import Foundation
import WGEXCore

/// What keeps the report true where the system's status stream says nothing, or not enough.
internal extension NEManagerClient {
    /// The report of a tunnel about to be stopped. One already down is notified of no change, so nothing is shown as
    /// stopping, and a report that still has it up takes what was just read.
    func showStopping(_ id: UUID, known: VPNManagerRecord?) {
        if let read = find(id)?.status ?? known?.status, !Self.isUp(read) {
            guard let published, published.manager == id, Self.isUp(published.status) else { return }
            statuses[id] = read
            report(read, of: id)
        } else if profileIDs[id] != nil,
                  focus == nil || focus == id || VPNManagerRecord.isLive(statuses[id] ?? known?.status ?? .disconnected)
        {
            // Stopping a profile that is not up never takes the report from the tunnel that is.
            focus = id; publish(.disconnecting, for: id)
        }
    }

    /// Ends a status this client assumed for its own operation when no notification has ended it: reads the system and
    /// reports what it says, or `unread` when it cannot be read. A newer status, heard meanwhile, stands.
    func settle(_ id: UUID, assumed: VPNStatus, unread: VPNStatus?) async {
        guard published?.manager == id, published?.status == assumed else { return }
        try? await reload()
        guard let status = find(id)?.status ?? unread, status != assumed,
              published?.manager == id, published?.status == assumed else { return }
        statuses[id] = status
        report(status, of: id)
    }

    /// The start of a restart whose stop is confirmed. The old session is over, whether or not the status stream shows it:
    /// its measurements and late answers are retired, and the new one gets its own generation.
    func confirmSession(_ record: VPNManagerRecord, operation: UInt64) async throws {
        guard focus == record.id, published?.manager == record.id else {
            return try await confirmStart(record, operation: operation)
        }
        restarting = record.id
        unheard = nil
        defer { restarting = nil }
        generation = generation.next()
        publish(.connecting, for: record.id)
        do { try await confirmStart(record, operation: operation) }
        catch {
            await settle(record.id, assumed: .connecting, unread: nil)
            throw error
        }
        // The system has been seen connected; the stream may not have said so yet, or may never.
        if published?.manager == record.id, published?.status == .connecting {
            statuses[record.id] = .connected
            report(.connected, of: record.id)
            unheard = record.id
        }
    }

    /// Whether the stream only now says that the restarted session is coming up, after the system was read as connected:
    /// taken as news it would start another session and drop what the provider has said. The system is read once more, so
    /// a tunnel that really is coming up again is not left shown as up.
    func isLateStart(_ status: VPNStatus, of id: UUID) -> Bool {
        guard unheard == id else { return false }
        guard status == .connecting else {
            unheard = nil
            return false
        }
        Task { [weak self] in await self?.recheckConnected(id) }
        return true
    }

    private func recheckConnected(_ id: UUID) async {
        await acquire()
        defer { release() }
        await settle(id, assumed: .connected, unread: .connecting)
    }

    /// A manager that a successful load no longer lists is gone: nothing more of it is reported or waited for, and the report
    /// moves to another manager that is up, or says idle.
    func retire(allBut present: Set<UUID>) {
        for id in profileIDs.keys.filter({ !present.contains($0) }) {
            profileIDs[id] = nil; statuses[id] = nil; unapplied[id] = nil
            awaitingConnection.remove(id)
            attempts[id, default: 0] &+= 1
        }
        guard let gone = focus, !present.contains(gone) else { return }
        focus = nil; published = nil; providerReport = nil
        if let next = Self.preferred(records ?? []) {
            generation = generation.next(); focus = next.id
            publish(next.status, for: next.id)
        } else {
            hub.publish(composed(.disconnected))
        }
    }
}
