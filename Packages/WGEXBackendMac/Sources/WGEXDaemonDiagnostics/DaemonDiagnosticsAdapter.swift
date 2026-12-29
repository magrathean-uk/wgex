// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import WGEXCore
import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXDiagnostics

/// Rings are partitioned at ingestion; a mixed process ring must never be passed to the archive builder.
public final class DaemonDiagnosticsAdapter: DaemonDiagnosticsProviding {
    private struct Rings: Sendable {
        let global = LogRing()
        var profiles: [UUID: LogRing] = [:]
        var changes = DaemonDiagnosticChanges()
        /// Removed profiles, whose late lines are dropped, and the lines their rings had taken.
        var retired: Set<UUID> = []
        var retiredLines: UInt64 = 0

        /// The ring of `profileID`, or the daemon-wide one when nil; none for a removed profile.
        mutating func ring(for profileID: UUID?) -> LogRing? {
            guard let id = profileID else { return global }
            guard !retired.contains(id) else { return nil }
            if let ring = profiles[id] {
                return ring
            }
            let ring = LogRing(); profiles[id] = ring; return ring
        }
    }

    private let rings = Mutex(Rings())
    private let redactor = Redactor()
    private let sections: @Sendable () async throws -> [DiagnosticsSection]
    private struct ExportState { var available = true; var failures: UInt64 = 0 }
    private let exportState = Mutex(ExportState())
    private let preparation = Mutex<(@Sendable () async throws -> Void)?>(nil)
    /// Rings live in memory, so a restart empties them; the manifest names this moment so a reader sees the boundary.
    private let startedAt: Date

    /// Sources run only when exporting; tests inject bounded text and never invoke host adapters.
    public init(sections: @escaping @Sendable () async throws -> [DiagnosticsSection] = { [] }, startedAt: Date = Date()) {
        self.sections = sections
        self.startedAt = startedAt
    }

    /// Lines taken by the daemon-wide ring and every profile's ring since this process started; a count, no content.
    public var logLinesTaken: UInt64? {
        rings.withLock { state in
            state.profiles.values.reduce(state.global.linesTaken &+ state.retiredLines) { $0 &+ $1.linesTaken }
        }
    }

    /// Preserves the concrete diagnostics boundary for deferred profile registration.
    public func sectionUnavailableFailure() -> any Error {
        DiagnosticsError.sectionUnavailable
    }

    #if os(macOS)
        /// Redacts a system snapshot. A section that cannot be read, is over its bound or whose tool failed becomes a labelled
        /// note, so the archive is still produced; the reason is a fixed word, never tool output.
        public static func system(snapshot: @escaping @Sendable () async throws -> DaemonSystemSnapshot) -> DaemonDiagnosticsAdapter {
            DaemonDiagnosticsAdapter(sections: {
                let sections: DaemonSystemSnapshot
                do { sections = try await snapshot() } catch {
                    try Task.checkCancellation()
                    if error is CancellationError { throw error }
                    return [.pf, .routes, .dns].map { .unavailable($0, reason: .unreadable) }
                }
                let limit = 1 << 20
                let pf: DiagnosticsSection = if sections.pf.status != 0 {
                    .unavailable(.pf, reason: .toolFailed)
                } else if sections.pf.stdout.utf8.count > limit {
                    .unavailable(.pf, reason: .tooLarge)
                } else {
                    .init(kind: .pf, text: sections.pf.stdout)
                }
                // Routes and DNS are not collected when PF is unavailable, so they are labelled rather than shown empty.
                let skipped = pf.unavailableReason != nil
                let routes: DiagnosticsSection = if skipped {
                    .unavailable(.routes, reason: .unreadable)
                } else if sections.routes.count > limit {
                    .unavailable(.routes, reason: .tooLarge)
                } else {
                    .init(kind: .routes, text: String(decoding: sections.routes, as: UTF8.self))
                }
                let dns: DiagnosticsSection = if skipped {
                    .unavailable(.dns, reason: .unreadable)
                } else if sections.dns.utf8.count > limit {
                    .unavailable(.dns, reason: .tooLarge)
                } else {
                    .init(kind: .dns, text: sections.dns)
                }
                return [pf, routes, dns]
            })
        }
    #endif

    /// After a failed startup registration the redactor does not know every private value, so an archive holds none of the text
    /// it would have to clean.
    public func disableExports() {
        exportState.withLock { $0.available = false; $0.failures &+= 1 }
    }

    /// Late wiring avoids a registry/adapter ownership cycle; a failed registration is retried on export.
    public func setPreparation(_ action: @escaping @Sendable () async throws -> Void) {
        preparation.withLock { $0 = action }
    }

    /// Frees the removed profile's ring; the count of lines taken keeps what it took.
    public func retire(_ profileID: UUID) {
        rings.withLock { state in
            state.retired.insert(profileID)
            state.retiredLines &+= state.profiles.removeValue(forKey: profileID)?.linesTaken ?? 0
            state.changes.forget(profileID)
        }
    }

    /// Register every installed profile, including other owners, before collecting global system sections.
    public func register(_ profile: TunnelProfile) {
        rings.withLock { _ = $0.retired.remove(profile.id) }
        redactor.register(
            [profile.name] + profile.interface.dns.map(\.stringRepresentation)
                + profile.interface.searchDomains + profile.peers.compactMap { $0.endpoint?.host }
                + profile.hooks.filter { $0.retained && !$0.text.isEmpty }.map(\.text),
        )
    }

    /// Retains only keyed fingerprints; temporary secret exports stay in wiped allocations.
    public func registerSecretWire(_ wire: borrowing SecretBytes) throws {
        do { try registerSecrets(wire) }
        catch { disableExports(); throw error }
    }

    private func registerSecrets(_ wire: borrowing SecretBytes) throws {
        let bundle = try SecretsWireLayout.decode(SecretBytes(parsing: wire))
        try registerKey(bundle.privateKey())
        for peer in bundle.presharedKeyPeers {
            if let key = try bundle.presharedKey(for: peer) {
                try registerKey(key)
            }
        }
        for id in bundle.carrierIDs {
            if let credential = try bundle.carrierCredential(for: id) {
                redactor.register(credential)
            }
        }
    }

    private func registerKey(_ key: consuming SecretBytes) throws {
        redactor.register(key)
        for encoding in [KeyEncoding.base64, .hex] {
            var encoded = try SecretBytes(zeroedCount: ByteCodec.encodedCount(key.count, encoding: encoding))
            try unsafe key.withUnsafeBytes { raw in
                try unsafe encoded.withUnsafeMutableBytes { try unsafe ByteCodec.encode(raw, into: $0, encoding: encoding) }
            }
            redactor.register(encoded)
        }
    }

    public func record(_ event: DaemonServiceEvent) async -> RedactedLogLine? {
        // Only fixed state vocabulary enters these rings. No request, profile document, UAPI or error text.
        let message: String
        switch event.event {
        case let .status(status): message = TunnelStatusSummary.sentence(for: status)
        case .needsSecrets: message = "Open WGEX to reconnect"
        default: return nil
        }
        let ring: LogRing? = rings.withLock { state in
            guard state.changes.receive(event) else { return nil }
            return state.ring(for: event.profileID)
        }
        guard let ring else { return nil }
        #if WGEX_LAB_BUILD
            if case let .status(status) = event.event {
                DaemonDiagnostics.status(status)
            }
        #endif
        let date = Date()
        ring.append(message, category: .daemon, date: date)
        return RedactedLogLine(date: date, category: "daemon", message: message, profileID: event.profileID)
    }

    /// Raw engine text enters the ring only; `logs` redacts it on the way out. A line beyond `engineLineByteLimit` is cut
    /// before storage so one line cannot evict the ring; the cut also drops the trailing run of key-alphabet characters, so
    /// a key split by the cut leaves no fragment too short for the redactor to recognise.
    public func recordEngine(_ message: String, date: Date, profileID: UUID?) {
        append(message, category: .engine, date: date, profileID: profileID)
    }

    /// Hook output has its own category, so the Log page shows it and `bundle` leaves it out: a script can print anything.
    public func recordHookOutput(_ message: String, date: Date, profileID: UUID?) {
        append(message, category: .hook, date: date, profileID: profileID)
    }

    private func append(_ message: String, category: LogCategory, date: Date, profileID: UUID?) {
        guard let ring = rings.withLock({ $0.ring(for: profileID) }) else { return }
        var text = message
        if text.utf8.count > Self.engineLineByteLimit {
            text = Self.prefix(text, bytes: Self.engineLineByteLimit)
            while let last = text.unicodeScalars.last, Self.keyAlphabet.contains(last) {
                text.unicodeScalars.removeLast()
            }
        }
        ring.append(text, category: category, date: date)
    }

    /// Longest engine line kept; wireguard-go lines are far shorter.
    public static let engineLineByteLimit = 2048
    /// Longest redacted message one `logs` reply carries per line.
    public static let replyLineByteLimit = 512
    /// Message bytes plus a fixed per-line allowance that one `logs` reply may carry, well inside the XPC payload limit.
    public static let replyByteBudget = 128 * 1024
    private static let replyLineOverhead = 160
    /// The XPC payload limit less room for the property list around the archive.
    private static let archiveByteBudget = DaemonDispatcher.maximumPayloadSize - 4096
    /// Base64, base64url and hexadecimal characters.
    private static let keyAlphabet = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_")

    private static func prefix(_ text: String, bytes limit: Int) -> String {
        guard text.utf8.count > limit else { return text }
        var end = text.startIndex, used = 0
        for scalar in text.unicodeScalars {
            let next = used + scalar.utf8.count
            guard next <= limit else { break }
            used = next; end = text.unicodeScalars.index(after: end)
        }
        return String(Substring(text.unicodeScalars[..<end]))
    }

    private func scoped(_ visible: Set<UUID>) -> [(UUID?, LogRing)] {
        rings.withLock { state in
            [(nil, state.global)] + visible.sorted { $0.uuidString < $1.uuidString }.compactMap { id in
                state.profiles[id].map { (id, $0) }
            }
        }
    }

    /// Newest lines last; at most `limit` (capped at 512) and `replyByteBudget`, each message redacted before it is cut to
    /// `replyLineByteLimit`, so the reply always fits one XPC payload.
    public func logs(since: Date?, limit: Int, visibleProfileIDs: Set<UUID>) async throws -> [RedactedLogLine] {
        collectLogs(since: since, limit: limit, visibleProfileIDs: visibleProfileIDs).kept
    }

    /// The bounded reply, and how many matching lines the bounds left out, so an export can say it is partial. An export takes
    /// no hook output.
    private func collectLogs(
        since: Date?, limit: Int, visibleProfileIDs: Set<UUID>, exporting: Bool = false,
    ) -> (kept: [RedactedLogLine], omitted: Int) {
        let bound = max(0, min(limit, 512))
        // The newest by date over all visible rings, chosen before anything is redacted.
        let rings = scoped(visibleProfileIDs)
        let recent = LogRing.newestLines(
            in: rings.map(\.1), using: redactor, since: since, limit: bound, excluding: exporting ? .hook : nil,
        )
        let lines = recent.lines.map { ring, line in
            RedactedLogLine(
                date: line.date,
                category: line.category,
                message: Self.prefix(line.message, bytes: Self.replyLineByteLimit),
                profileID: rings[ring].0,
            )
        }
        var kept: [RedactedLogLine] = [], used = 0
        for line in lines.reversed() {
            used += line.message.utf8.count + Self.replyLineOverhead
            guard used <= Self.replyByteBudget else { break }
            kept.append(line)
        }
        return (Array(kept.reversed()), recent.matching - kept.count)
    }

    public func bundle(_ request: DiagnosticsRequest, visibleProfileIDs: Set<UUID>) async throws -> DiagnosticsBundle {
        guard try await redactorIsComplete() else { return try withheldBundle(logsWithheld: request.includeLogs) }
        // An empty list means every profile the caller owns (DiagnosticsRequest.profileIDs), never none.
        let visible = request.profileIDs.isEmpty ? visibleProfileIDs : visibleProfileIDs.intersection(request.profileIDs)
        try Task.checkCancellation()
        let filtered = LogRing()
        var omitted = 0
        if request.includeLogs {
            let collected = collectLogs(since: request.since, limit: 512, visibleProfileIDs: visible, exporting: true)
            omitted = collected.omitted
            for line in collected.kept {
                // The producer's own category survives, so engine and daemon lines stay distinguishable in the archive.
                filtered.append(line.message, category: LogCategory(rawValue: line.category) ?? .daemon, date: line.date)
            }
        }
        let collected: [DiagnosticsSection]
        do { collected = try await sections() } catch {
            try Task.checkCancellation()
            if error is CancellationError { throw error }
            collected = [.unavailable(.systemInfo, reason: .unreadable)]
        }
        let source = CollectedDaemonSections(sections: collected)
        try Task.checkCancellation()
        // The archive travels in one reply, so it is bounded by the XPC payload, not by the builder's own limit.
        let builder = DiagnosticsBundleBuilder(redactor: redactor, maximumBytes: Self.archiveByteBudget)
        let archive = try builder.build(
            rings: request.includeLogs ? [filtered] : [],
            sources: [source],
            context: DiagnosticsBundleContext(collectorStartedAt: startedAt, omittedLogLines: omitted),
        )
        return DiagnosticsBundle(createdAt: archive.createdAt, archive: archive.archive)
    }
}

private extension DaemonDiagnosticsAdapter {
    /// Retries the registration of every installed tunnel and its keys. False when a stored tunnel or key could not be read:
    /// text could then carry a private value the redactor does not know.
    func redactorIsComplete() async throws -> Bool {
        guard let prepare = preparation.withLock({ $0 }) else { return exportState.withLock { $0.available } }
        let before = exportState.withLock { $0.failures }
        do { try await prepare() } catch {
            try Task.checkCancellation()
            if error is CancellationError { throw error }
            return false
        }
        return exportState.withLock {
            if $0.failures == before {
                $0.available = true
            }
            return $0.available
        }
    }

    /// The archive of a daemon whose redactor is incomplete: no log line and no system section, none of which is even
    /// collected, and a manifest that names the step that failed. It is what shows that the key storage is the fault.
    func withheldBundle(logsWithheld: Bool) throws -> DiagnosticsBundle {
        let withheld = CollectedDaemonSections(sections: [.pf, .routes, .dns].map { .unavailable($0, reason: .keysUnreadable) })
        let archive = try DiagnosticsBundleBuilder(redactor: redactor).build(
            rings: [], sources: [withheld],
            context: DiagnosticsBundleContext(collectorStartedAt: startedAt, logsWithheld: logsWithheld),
        )
        return DiagnosticsBundle(createdAt: archive.createdAt, archive: archive.archive)
    }
}

private struct CollectedDaemonSections: DiagnosticsSectionSource {
    let sections: [DiagnosticsSection]
    func diagnosticsSections() -> [DiagnosticsSection] {
        sections
    }
}
