// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import WGEXCore
import WGEXDaemonProtocol

/// One durable trial record. A process restart never trusts its relative awake-time deadline.
public struct CutoverRecord: Codable, Sendable, Hashable {
    /// Fences obsolete expiry tasks after a new trial.
    public let id: UUID
    /// Daemon launch that armed the trial; absent in legacy records, which require startup rollback.
    public let launchID: UUID?
    /// Trial target and authenticated owner, retained for recovery after intent is cleared.
    public let profileID: UUID
    /// Owner from the registry, never supplied in the request body.
    public let ownerUID: UInt32
    /// Public lifecycle state, including the advisory wall-clock deadline.
    public var state: CutoverState
    /// Relative SuspendingClock deadline; valid only in the arming process.
    public var awakeDeadlineSeconds: Int64
    /// Fractional component of the relative awake deadline.
    public var awakeDeadlineAttoseconds: Int64
    /// True until all rollback effects and their final journal write complete.
    public var rollbackPending = false
    /// Fixed step names; arbitrary system errors and secrets never enter the record.
    public var failures: [String] = []

    /// Creates a write-ahead record before tunnel intent or network effects.
    public init(profileID: UUID, ownerUID: UInt32, deadline: Date, awakeDeadline: Duration, launchID: UUID? = nil) {
        id = UUID(); self.launchID = launchID; self.profileID = profileID; self.ownerUID = ownerUID
        state = .armed(deadline: deadline)
        awakeDeadlineSeconds = awakeDeadline.components.seconds
        awakeDeadlineAttoseconds = awakeDeadline.components.attoseconds
    }

    package var awakeDeadline: Duration {
        Duration(secondsComponent: awakeDeadlineSeconds, attosecondsComponent: awakeDeadlineAttoseconds)
    }

    /// The trial is armed: neither confirmed nor rolled back.
    package var isArmed: Bool {
        if case .armed = state {
            return true
        }
        return false
    }
}

public enum DaemonStep: String, Codable, Sendable, CaseIterable {
    case validateSecrets, blocking, resolve, allowEndpoints, createEngine, configureEngine, engineUp
    case configureInterface, installRoutes, installDNS, verify, connected, killStates, commit
    case stopBlocking, removeDNS, removeRoutes, engineDown, engineShutdown, finalPolicy, releaseToken, stopKillStates, deleteSecrets
    case reconcileBlocking, inspectReality, closeCaptive, applyIntents, openCaptive
    case rotateCandidate, retryBackoff
    /// Cutover rollback checkpoints, separate from ordinary blocking recovery.
    case cutoverIntent, cutoverBootIntent, cutoverComplete
}

public struct DaemonJournalEntry: Codable, Sendable, Hashable {
    public enum Action: String, Codable, Sendable { case willApply, didApply, undo, didUndo }
    public let generation: Generation
    public let step: DaemonStep
    public let action: Action
    public init(generation: Generation, step: DaemonStep, action: Action) {
        self.generation = generation; self.step = step; self.action = action
    }
}

/// Kernel identity of an interface the daemon fences (M1-18). A utun name alone can be reused by another application,
/// so the daemon's utun is also held by this process's kernel-control descriptor; a physical interface carries its
/// link-layer address. The kernel's ifi_lastchange is not part of it: XNU moves it in whole seconds on its own (guest
/// run 6: en0 about 0.2 s and utun4 about 5 s after protected, with no daemon change), so it is no identity token.
public struct TunnelIdentity: Codable, Sendable, Hashable {
    public let name: String
    public let interfaceIndex: UInt32
    /// The daemon's utun only: the open descriptor of the engine that created it. Absent for physical interfaces, in
    /// records written before M1-18, and whenever this process holds no descriptor reporting the name.
    public let descriptor: TunnelDescriptor?
    /// Physical interfaces only: the link-layer address, lowercase colon-separated hex; nil when there is none (utun).
    public let linkAddress: String?
    public init(name: String, interfaceIndex: UInt32, descriptor: TunnelDescriptor? = nil, linkAddress: String? = nil) {
        self.name = name; self.interfaceIndex = interfaceIndex; self.descriptor = descriptor; self.linkAddress = linkAddress
    }

    /// Source compatibility for fixtures outside this package written before M1-18 (WGEXUI ControllerShellFixture).
    /// The stamp is discarded; without a descriptor no tunnel fence admits the identity.
    @_disfavoredOverload
    public init(name: String, interfaceIndex: UInt32, creationID _: UUID) {
        self.init(name: name, interfaceIndex: interfaceIndex)
    }
}

/// The utun kernel-control descriptor this daemon process holds for one generation's engine (M1-18). The Go engine
/// creates the utun in this process (tun_kind 2) and owns the descriptor until shutdown; while it is open the kernel
/// cannot hand that utun unit to anyone else. Only the current process can hold it, so after a restart, or for another
/// generation whose engine reuses the descriptor number, the recorded value never matches again.
public struct TunnelDescriptor: Codable, Sendable, Hashable {
    public let fd: Int32
    public let generation: Generation
    public init(fd: Int32, generation: Generation) {
        self.fd = fd; self.generation = generation
    }
}

/// Who started the intended tunnel (ADR-030 section 8).
public enum IntentOrigin: String, Codable, Sendable, Hashable { case manual, onDemand }

public struct TunnelIntent: Codable, Sendable, Hashable {
    public let profileID: UUID
    public let ownerUID: UInt32
    /// Nil reads as `manual`; manual starts keep writing nil, so earlier journals and fixtures compare equal.
    public let origin: IntentOrigin?
    public init(profileID: UUID, ownerUID: UInt32, origin: IntentOrigin? = nil) {
        self.profileID = profileID; self.ownerUID = ownerUID; self.origin = origin == .manual ? nil : origin
    }

    /// The tunnel was started by an on-demand rule.
    public var startedOnDemand: Bool {
        origin == .onDemand
    }
}

/// Write-ahead identities include attempted operations, so a crash between effect and acknowledgement is recoverable.
public struct GenerationResources: Codable, Sendable, Hashable {
    /// Darwin net/route.h RTF_PROTO2; fixed in the on-disk schema, including on SDKs without routing headers.
    public static let protocol2RouteFlag: Int32 = 0x4000
    public let generation: Generation
    public var attemptedSteps: Set<DaemonStep> = []
    public var identity: TunnelIdentity?
    public var addresses: [IPAddressRange] = []
    public var routeFlags: Int32 = Self.protocol2RouteFlag
    public var routes: [RouteSpec] = []
    /// Separately fenced physical-interface route; absent in older checkpoints.
    public var canaryRoute: OwnedCanaryRoute?
    public var dns: DNSConfiguration?
    public var dnsKey: String?
    public init(generation: Generation) {
        self.generation = generation
    }
}

public struct CaptiveWindowRecord: Codable, Sendable, Hashable {
    public let expiresAtWall: Date
    /// A restart makes the continuous deadline undetermined; reconciliation closes the window.
    public let expiresAtContinuousSeconds: Int64
    public let expiresAtContinuousAttoseconds: Int64?
    public var continuousDeadline: Duration {
        Duration(secondsComponent: expiresAtContinuousSeconds, attosecondsComponent: expiresAtContinuousAttoseconds ?? 0)
    }

    public let wasExtended: Bool?
    public var extended: Bool {
        wasExtended ?? false
    }

    public init(
        expiresAtWall: Date, expiresAtContinuousSeconds: Int64, expiresAtContinuousAttoseconds: Int64 = 0, extended: Bool = false,
    ) {
        self.expiresAtWall = expiresAtWall; self.expiresAtContinuousSeconds = expiresAtContinuousSeconds
        self.expiresAtContinuousAttoseconds = expiresAtContinuousAttoseconds
        wasExtended = extended
    }
}

public struct DaemonJournalDocument: Codable, Sendable, Hashable {
    /// Version two requires append-log replay; version-one snapshots migrate before any new append. Version three is a version
    /// two whose resources hold an IPv6 router (`OwnedCanaryRoute.ipv6Router`), so that an older build refuses it instead of
    /// losing the two routes that go through it. Version four is one whose resources hold a local network
    /// (`OwnedCanaryRoute.localNetwork`), refused by an older build for the same reason (`DaemonJournal.version`).
    public var schemaVersion = 2
    public var generation = Generation(rawValue: 0)
    public var pendingSecretDeletions: Set<UUID> = []
    public var intent: TunnelIntent?
    public var loginSuspended: Bool?
    public var protectionOwnerUID: UInt32?
    public var settings = MacGlobalSettings.defaults
    public var pfPolicy: PacketFilterPolicy = .disconnected
    public var pfToken: String?
    /// Boot identity associated with the owned enable reference; nil for legacy journals.
    public var pfBootSession: UUID?
    /// Acquiring child PID, paired with token and boot identity.
    public var pfTokenPID: Int32?
    /// Durable before the child may execute pfctl -E.
    public var pfEnableAttempted: PFEnableAttempt?
    /// Tunnel addresses whose port translation states may remain (M08-T19); absent in older journals.
    public var pfNATSources: [String]?
    /// The interfaces those sources translated on (M08-T19 R1); absent in older journals.
    public var pfNATInterfaces: [String]?
    /// A disconnect has not yet verified its empty load (M08-T19); absent in older journals.
    public var pfEmptyPending: Bool?
    /// Resolvers whose system-resolver exception states may remain (dnsfree review High 1); absent in older journals.
    public var pfDNSDestinations: [String]?
    /// Set only after orderly shutdown policy completion, cleared at startup.
    public var cleanShutdownAt: Date?
    public var resources: [GenerationResources] = []
    public var captiveWindow: CaptiveWindowRecord?
    /// Absent in journals written before protocol 7.
    public var cutover: CutoverRecord?
    public var lastGoodAddresses: [String: [String]] = [:]
    public var entries: [DaemonJournalEntry] = []
    /// The uninstall marker (M05-T07): written first by `uninstall(purgeState:)` and kept after it completes, so the daemon
    /// stays inert at every later launch until a fresh secure install clears it. Absent in journals that never saw one.
    public var uninstall: UninstallRecord?
    /// The teardown in progress (M08-T19c): written before a stop, a recovery stop or a cutover rollback takes its first
    /// destructive step, cleared only once that teardown has finished. Journals written before M08-T19c have no key, which
    /// decodes as nil: no teardown pending.
    public var pendingTeardown: PendingTeardownRecord?
    public init() {}
}

/// The durable "teardown pending" marker (M08-T19c), the one record the teardown gate reads in this process and the next.
public struct PendingTeardownRecord: Codable, Sendable, Hashable {
    /// The id a legacy mark journals (M08-T19d): the RFC 9562 Max UUID, whose version and variant bits no generated (version
    /// 4) profile id carries and which registration refuses (M08-T19e). A reader from before M08-T19d, which requires the
    /// field, decodes it as an id no profile has.
    public static let legacyProfileID = TunnelProfile.reservedID

    /// The profile being torn down; nil for the teardown a journal from before M08-T19c left (no intent, resources still
    /// owned), which names no profile (M08-T19d): it is journalled as `legacyProfileID` and read back as nil, so it is
    /// never a stop or retry target.
    public var profileID: UUID? {
        get { journalledProfileID == Self.legacyProfileID ? nil : journalledProfileID }
        set { journalledProfileID = newValue ?? Self.legacyProfileID }
    }

    /// The field as journalled, never absent (M08-T19d).
    private var journalledProfileID: UUID
    /// The generations whose DNS session (and routes) the teardown removes, sorted and unique.
    public var dnsGenerations: [Generation]
    /// The port translation record to clean up, as journalled when the teardown began (and kept by any later marking).
    public var natSources: [String]?
    /// The interfaces those sources translated on.
    public var natInterfaces: [String]?
    /// The cutover trial this teardown rolls back; nil for a stop.
    public var rollbackOf: UUID?

    /// Creates a marker; the controller builds it from the journal when a teardown begins.
    public init(
        profileID: UUID?, dnsGenerations: [Generation], natSources: [String]? = nil, natInterfaces: [String]? = nil,
        rollbackOf: UUID? = nil,
    ) {
        journalledProfileID = profileID ?? Self.legacyProfileID; self.dnsGenerations = dnsGenerations
        self.natSources = natSources; self.natInterfaces = natInterfaces; self.rollbackOf = rollbackOf
    }

    private enum CodingKeys: String, CodingKey {
        case journalledProfileID = "profileID"
        case dnsGenerations, natSources, natInterfaces, rollbackOf
    }
}

/// The durable uninstall marker: the steps done so far, in order, so a retry or the next launch resumes after them.
/// File identity of the daemon image, captured when its process starts.
public struct DaemonExecutableIdentity: Codable, Sendable, Hashable {
    public let path: String
    public let device: UInt64
    public let inode: UInt64
    public let created: Date
    public let modified: Date

    public static func current() -> Self? {
        guard let url = Bundle.main.executableURL else { return nil }
        return file(at: url)
    }

    package static func file(at executable: URL) -> Self? {
        let url = executable.resolvingSymlinksInPath()
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: url.path),
              let device = (attributes[.systemNumber] as? NSNumber)?.uint64Value,
              let inode = (attributes[.systemFileNumber] as? NSNumber)?.uint64Value,
              let created = attributes[.creationDate] as? Date,
              let modified = attributes[.modificationDate] as? Date else { return nil }
        return Self(path: url.path, device: device, inode: inode, created: created, modified: modified)
    }
}

public struct UninstallRecord: Codable, Sendable, Hashable {
    /// Whether this confirmed uninstall removes the remaining daemon state files.
    public var purgeState: Bool
    public var finished: [UninstallStep]
    /// Every step is done.
    public var completed: Bool
    /// Missing on older journals or when file identity could not be read; never evidence of reinstall.
    public var executableIdentity: DaemonExecutableIdentity?

    public init(purgeState: Bool, finished: [UninstallStep] = [], completed: Bool = false) {
        self.purgeState = purgeState; self.finished = finished; self.completed = completed
    }

    /// The steps this uninstall runs, in order.
    public var steps: [UninstallStep] {
        UninstallStep.allCases.filter { $0 != .purgeState || purgeState }
    }

    /// The first step still owed; nil when every step is done.
    public var pendingStep: UninstallStep? {
        steps.first { !finished.contains($0) }
    }

    /// What `status` reports.
    public var progress: UninstallProgress {
        UninstallProgress(completed: completed, purgeState: purgeState, pendingStep: completed ? nil : pendingStep)
    }
}

/// Synchronous transactions keep allocation and generation validation atomic with publication.
public protocol DaemonJournalling: Sendable {
    func snapshot() -> DaemonJournalDocument
    func allocate(intent: TunnelIntent?, deletingSecretsOf: UUID?) throws -> Generation
    func mutate(generation: Generation?, _ body: (inout DaemonJournalDocument) throws -> Void) throws
    /// Uninstall with `purgeState` (M05-T07): removes every file of the state directory except the journal's own, keeping
    /// the directories the stores hold open. The caller then reduces the journal to the uninstall marker.
    func purgeStateFiles() throws
}

public final class DaemonJournal: DaemonJournalling {
    private let directory: StateDirectory
    private let state: Mutex<JournalState>
    private let transactions = NSLock()
    /// This launch found the stored files damaged and replaced them (`DaemonJournal.loadRepairingDamage`).
    public let replacedDamagedFiles: Bool

    /// `repairingDamage` is the daemon's start: a damaged journal is replaced by a safe one instead of refusing every launch.
    public init(directory: StateDirectory, repairingDamage: Bool = false) throws {
        self.directory = directory
        var restored: JournalState, migrate: Bool
        if repairingDamage {
            (restored, migrate, replacedDamagedFiles) = try Self.loadRepairingDamage(directory)
        } else {
            (restored, migrate) = try Self.load(directory)
            replacedDamagedFiles = false
        }
        state = Mutex(restored)
        if migrate {
            restored.logBytes = try checkpoint(restored)
            state.withLock { $0 = restored }
        }
    }

    /// The one load path, shared by `init`, the damage check and in-place recovery: reads journal.json and journal.log,
    /// replays, truncates a torn tail and compacts. `migrate` is true when the result must be rewritten as a checkpoint of the
    /// version it needs.
    package static func load(_ directory: StateDirectory) throws -> (state: JournalState, migrate: Bool) {
        let checkpoint: JournalCheckpoint
        let stored = try directory.read("journal.json")
        if let bytes = stored {
            // The version alone first: the fields of a newer one may have changed, and failing to decode them is no damage.
            try requireReadable(JSONDecoder().decode(JournalVersion.self, from: bytes).schemaVersion)
            checkpoint = try JSONDecoder().decode(JournalCheckpoint.self, from: bytes)
        } else {
            checkpoint = JournalCheckpoint(document: .init(), sequence: 0)
        }
        let bytes = try directory.read("journal.log") ?? Data()
        var restored = try JournalRecord.replay(bytes, checkpoint: checkpoint)
        if restored.logBytes < bytes.count {
            try directory.truncate("journal.log", to: restored.logBytes, durable: true)
        }
        let version = Self.version(for: restored.document)
        let migrate = stored == nil || checkpoint.document.schemaVersion == 1 || restored.document.schemaVersion != version
        restored.document.schemaVersion = version
        restored.document = compact(restored.document)
        return (restored, migrate)
    }

    private static let readableVersions = 1 ... 4

    /// Refuses a document of a version this build cannot read, which leaves the files as they are.
    package static func requireReadable(_ version: Int) throws {
        guard readableVersions.contains(version) else { throw DaemonFailure.journalInvalidVersion }
    }

    /// The version a document is written with: the lowest one that says everything it holds.
    package static func version(for document: DaemonJournalDocument) -> Int {
        if document.resources.contains(where: { $0.canaryRoute?.localNetwork != nil }) {
            return 4
        }
        return document.resources.contains { $0.canaryRoute?.ipv6Router != nil } ? 3 : 2
    }

    /// After a checkpoint write whose outcome is ambiguous, re-reads the files through `load` and adopts them, so the
    /// mutation that follows builds on what is really durable. Called under `transactions`. When the re-read fails the
    /// flag stays set and the transaction is refused with an existing failure code; a later attempt re-reads again.
    private func recoverIfNeeded() throws {
        let current = state.withLock { $0 }
        guard current.recoveryRequired, !current.failed else { return }
        var adopted: JournalState
        let migrate: Bool
        do {
            let stored = try directory.read("journal.json")
            guard stored != nil else { throw DaemonFailure.stateInvalidDocument }
            (adopted, migrate) = try Self.load(directory)
        } catch let failure as DaemonFailure {
            throw failure.kind == .journalInvalidVersion ? failure : DaemonFailure.stateInvalidDocument
        } catch {
            throw DaemonFailure.stateInvalidDocument
        }
        adopted.recoveryRequired = true
        state.withLock { $0 = adopted }
        if migrate {
            adopted.logBytes = try checkpoint(adopted)
        }
        adopted.recoveryRequired = false
        state.withLock { $0 = adopted }
    }

    /// The sequence of the newest durable record; cross-language fixtures and tests compare it.
    package var sequence: UInt64 {
        state.withLock { $0.sequence }
    }

    public func snapshot() -> DaemonJournalDocument {
        state.withLock { $0.document }
    }

    public func allocate(intent: TunnelIntent?, deletingSecretsOf: UUID?) throws -> Generation {
        transactions.lock(); defer { transactions.unlock() }
        try recoverIfNeeded()
        var next = snapshot()
        guard next.generation.rawValue < UInt64.max else { throw DaemonFailure.journalExhausted }
        next.generation = Generation(rawValue: next.generation.rawValue + 1); next.intent = intent
        if let deletingSecretsOf {
            next.pendingSecretDeletions.insert(deletingSecretsOf)
        }
        if let intent {
            next.protectionOwnerUID = intent.ownerUID
            next.pendingSecretDeletions.remove(intent.profileID)
        }
        try commit(next)
        return next.generation
    }

    public func mutate(generation: Generation?, _ body: (inout DaemonJournalDocument) throws -> Void) throws {
        transactions.lock(); defer { transactions.unlock() }
        try recoverIfNeeded()
        var next = snapshot()
        if let generation, generation != next.generation {
            throw DaemonFailure.journalStaleGeneration
        }
        try body(&next)
        try commit(next)
    }

    private func commit(_ value: DaemonJournalDocument) throws {
        let previous = state.withLock { $0 }
        guard !previous.failed else { throw DaemonFailure.stateInvalidDocument }
        guard Self.readableVersions.contains(value.schemaVersion) else { throw DaemonFailure.journalInvalidVersion }
        var value = value
        value.schemaVersion = Self.version(for: value)
        let next = Self.compact(value)
        guard next != previous.document else { return }
        guard previous.sequence < UInt64.max else { throw DaemonFailure.journalExhausted }
        var updated = JournalState(document: next, sequence: previous.sequence + 1, logBytes: previous.logBytes)
        do {
            if previous.document.generation != next.generation || Self.requiresCheckpoint(previous.document, next) {
                // Allocation is a durable resource-ownership fence, not a history-only step. Cutover changes and
                // the clean-shutdown mark checkpoint too, so offline recovery can read journal.json without replay.
                updated.logBytes = try checkpoint(updated)
            } else {
                let frame = try JournalRecord.encode(
                    previous: previous.document,
                    value: value,
                    sequence: updated.sequence,
                    durable: Self.requiresDurability(previous.document, next),
                )
                if updated.logBytes + frame.count > 8 * 1024 * 1024 {
                    updated.logBytes = try checkpoint(previous)
                }
                try directory.append("journal.log", with: frame, durable: Self.requiresDurability(previous.document, next))
                updated.logBytes += frame.count
            }
        } catch {
            if let failure = error as? DaemonFailure, failure.kind == .stateRollbackFailed {
                state.withLock { $0.failed = true }
            }
            throw error
        }
        state.withLock { $0 = updated }
        if updated.logBytes > 65536, let remaining = try? checkpoint(updated) {
            state.withLock { $0.logBytes = remaining }
        }
    }

    /// Writes journal.json. The rename can publish the new name before the directory sync reports failure, so after any
    /// failure the on-disk file may already cover `value.sequence` while memory still holds the previous sequence. After
    /// a failure we re-read journal.json; only when it provably is not the checkpoint we tried to write (the old file is
    /// intact) may the journal carry on. Otherwise (published, unreadable, or undecidable) it sets `recoveryRequired`,
    /// and the next transaction re-reads journal.json and journal.log (`recoverIfNeeded`) and adopts them before it
    /// applies its change. Recovery files are never deleted here.
    private func checkpoint(_ value: JournalState) throws -> Int {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        do {
            try directory.replace("journal.json", with: encoder.encode(JournalCheckpoint(
                document: value.document, sequence: value.sequence,
            )), durable: true)
        } catch {
            if !publicationExcluded(value) {
                state.withLock { $0.recoveryRequired = true }
            }
            throw error
        }
        // The checkpoint sequence makes old records harmless if truncation cannot finish.
        do { try directory.truncate("journal.log", to: 0, durable: true); return 0 }
        catch { return value.logBytes }
    }

    /// True only when journal.json was read back and does not carry the attempted sequence or beyond.
    private func publicationExcluded(_ value: JournalState) -> Bool {
        guard let bytes = try? directory.read("journal.json"),
              let found = try? JSONDecoder().decode(JournalCheckpoint.self, from: bytes) else { return false }
        return found.sequence < value.sequence
    }

    public func purgeStateFiles() throws {
        transactions.lock(); defer { transactions.unlock() }
        try directory.removeFiles(keeping: ["journal.json", "journal.log"])
    }

    private static func requiresDurability(_ old: DaemonJournalDocument, _ next: DaemonJournalDocument) -> Bool {
        old.uninstall != next.uninstall || old.settings != next.settings || old.resources != next.resources
            || old.pfPolicy != next.pfPolicy || old.pfToken != next.pfToken
            || old.pfBootSession != next.pfBootSession || old.pfTokenPID != next.pfTokenPID || old.pfEnableAttempted != next
            .pfEnableAttempted || old.cutover != next.cutover || old.pfNATSources != next.pfNATSources
            || old.pfNATInterfaces != next.pfNATInterfaces || old.pfEmptyPending != next.pfEmptyPending
            || old.pfDNSDestinations != next.pfDNSDestinations
            || old.pendingTeardown != next.pendingTeardown
    }

    /// Rare transitions whose whole document must be readable from the checkpoint file alone (offline recovery).
    private static func requiresCheckpoint(_ old: DaemonJournalDocument, _ next: DaemonJournalDocument) -> Bool {
        old.cutover != next.cutover || (old.cleanShutdownAt == nil && next.cleanShutdownAt != nil) || old.uninstall != next.uninstall
    }

    package static func compact(_ value: DaemonJournalDocument) -> DaemonJournalDocument {
        var next = value
        let current = next.generation.rawValue
        next.entries = next.entries.filter { $0.generation.rawValue == current || (current > 0 && $0.generation.rawValue == current - 1) }
        var seen: Set<DaemonJournalEntry> = []
        next.entries = next.entries.reversed().filter { seen.insert($0).inserted }.reversed()
        return next
    }
}

public extension DaemonJournalling {
    func allocate(intent: TunnelIntent?) throws -> Generation {
        try allocate(intent: intent, deletingSecretsOf: nil)
    }

    /// A journal without a state directory cannot purge one; the purge step fails and stays owed.
    func purgeStateFiles() throws {
        throw DaemonFailure.uninstall(.purgeState)
    }
}
