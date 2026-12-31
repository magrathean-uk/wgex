// SPDX-License-Identifier: MIT
import Foundation
import Observation
import WGEXCore

/// UI-owned draft. Keys stay in wiped buffers; printable representations are redacted.
@MainActor @Observable
public final class ProfileEditorModel: CustomStringConvertible, CustomReflectable {
    public var draft: ProfileEditorDraft {
        didSet { validationRevision += 1 }
    }

    public private(set) var publicKey: PublicKey {
        didSet { validationRevision += 1 }
    }

    /// True while the owner is persisting a validated snapshot and its keys.
    public private(set) var isSaving = false
    /// Where the last save got to; the baseline moves only on `.saved` (see `save(using:describing:)`).
    public package(set) var saveStage: EditorSaveStage = .idle
    public var showsDiscardConfirmation = false
    public private(set) var actionFailed = false
    /// The iOS on-demand editor (M06-T06). A change writes the draft's policy: the stored one while the form matches it,
    /// otherwise the form's own; the macOS form is reset to that policy so it never rewrites it.
    public var iosOnDemand: IOSOnDemandForm {
        didSet { applyIOSOnDemand() }
    }

    public let publicKeysInUse: Set<PublicKey>
    /// DEC-088, Mac only: a new or still incomplete tunnel saves with a name and a key alone; a missing address or server
    /// is then a warning that blocks activation, not saving. Off (iPhone, iPad, TV) keeps the full `validate()` gate.
    public let allowsIncomplete: Bool
    public let isScratch: Bool

    @ObservationIgnored package private(set) var sourceProfile: TunnelProfile
    /// The document this editor opened on, whatever changes in the app's list or on disk while it is open. The owner's save
    /// replaces this version only.
    public let openedProfile: TunnelProfile
    @ObservationIgnored private var initialDraft: ProfileEditorDraft
    @ObservationIgnored private var privateKey: EditorSecret?
    @ObservationIgnored private var presharedKeys: [UUID: EditorSecret] = [:]
    /// The kept original's text the editor opened with: comments and unused lines changed in Edit as Text are an edit too.
    @ObservationIgnored private var initialOriginal: String?
    @ObservationIgnored private var initialPrivateKey: EditorSecret?
    @ObservationIgnored private var initialPresharedKeys: [UUID: EditorSecret] = [:]
    /// Counts "Add current network" requests; a newer one, a save and the editor closing each end the one before.
    @ObservationIgnored private var networkRequest = 0
    /// Explicit observation token; noncopyable buffers cannot use Observation's generated accessor.
    private var secretRevision = 0 {
        didSet { validationRevision += 1 }
    }

    private var baselineRevision = 0
    public private(set) var keyErrors: Set<EditorField> = [] {
        didSet { validationRevision += 1 }
    }

    package var validationRevision = 0
    /// The Split DNS domains while another DNS policy is chosen, so that choosing Split DNS again brings them back.
    @ObservationIgnored package var parkedSplitDomains: [String] = []
    /// Counts key changes made outside a key row (a generated pair, a cleared preshared key, a removed server, Edit as Text),
    /// so a revealed row hides instead of showing a key the model no longer holds.
    public private(set) var keyResetRevision = 0
    @ObservationIgnored package var cachedValidation: (revision: Int, diagnostics: [EditorDiagnostic])?
    @ObservationIgnored package var cachedRouteInputs: (revision: Int, inputs: EditorRouteInputs)?
    /// How often the route inputs were worked out, for the tests.
    @ObservationIgnored package var routeInputBuilds = 0

    public init(
        profile: TunnelProfile = TunnelProfile(name: ""),
        publicKeysInUse: Set<PublicKey> = [],
        allowsIncomplete: Bool = false,
        isScratch: Bool = false,
    ) {
        let initial = ProfileEditorDraft(profile)
        sourceProfile = profile; openedProfile = profile; draft = initial; initialDraft = initial; initialOriginal = profile.original?.text
        iosOnDemand = IOSOnDemandForm(policy: profile.onDemand)
        publicKey = profile.interface.publicKey; self.publicKeysInUse = publicKeysInUse
        self.allowsIncomplete = allowsIncomplete; self.isScratch = isScratch
    }

    public convenience init(
        profile: TunnelProfile,
        secrets: borrowing ParsedSecrets,
        publicKeysInUse: Set<PublicKey> = [],
        allowsIncomplete: Bool = false,
    ) throws {
        self.init(profile: profile, publicKeysInUse: publicKeysInUse, allowsIncomplete: allowsIncomplete)
        privateKey = try secrets.withKey(profile.secrets.privateKey) { try EditorSecret(SecretBytes(copying: $0)) }
        // Derive rather than trusting the caller's public metadata.
        publicKey = try PrivateKey(bytes: privateKeyCopy()).publicKey()
        for peer in draft.peers {
            if let ref = peer.presharedReference {
                presharedKeys[peer.id] = try secrets.withKey(ref) { try EditorSecret(SecretBytes(copying: $0)) }
            }
        }
        initialPrivateKey = privateKey; initialPresharedKeys = presharedKeys
    }

    /// The tunnel this editor opened on (a fresh id for a new one). Lets the app tell whether an edit of that tunnel is open.
    public var profileID: UUID { sourceProfile.id }

    /// The kill switch the editor opened with. The app compares it with the saved profile before the editor's own save.
    public var openedKillSwitch: Bool { openedProfile.protection.killSwitch }

    public var description: String {
        "ProfileEditorModel(<redacted>)"
    }

    public var customMirror: Mirror {
        Mirror(self, children: EmptyCollection<Mirror.Child>())
    }

    public var isDirty: Bool {
        _ = secretRevision
        return draft.editedValues != initialDraft.editedValues || !sameSecrets || !keyErrors.isEmpty || iosOnDemandEdited
            || hookRequestPending || sourceProfile.original?.text != initialOriginal
    }

    /// Mac only: what the user chose for the hook lines. `runAnyway` is acted on by the owner after a successful save (it
    /// needs the saved text, and the administrator prompt); `off` after approval asks the owner to withdraw it.
    public var hookChoice = HookChoice.off
    /// The hash the daemon holds hook consent for, set by the owner when the editor opens (nil: none).
    public var hookConsentedHash: String?
    /// True when the daemon could not say whether hooks are approved (the read failed).
    public var hookConsentUnknown = false
    public var hooksRevokeRequested = false
    /// The Edit as Text view holds text the draft does not have yet; set by the sheet, so that Quit asks about it too.
    @ObservationIgnored public var hasUnsavedText = false
    /// Quit asked about the unsaved changes: once they are discarded the app goes on quitting.
    @ObservationIgnored public var quitsAfterDiscard = false
    /// Why the last Convert left a line that adds a route; shown with the other warnings.
    package var hookConversionNotes: [ConfigDiagnostic] = [] {
        didSet { validationRevision += 1 }
    }

    public var canSave: Bool {
        !diagnostics.contains { $0.diagnostic.severity == .error } && !(iosOnDemandEdited && !iosOnDemand.issues.isEmpty)
    }

    /// True when the iOS on-demand form differs from the saved policy; its list problems then block a save.
    public var iosOnDemandEdited: Bool {
        iosOnDemand != IOSOnDemandForm(policy: initialDraft.onDemand)
    }

    /// True while the keys hold exactly what the editor opened with, so the owner can keep the stored key items and their
    /// references instead of writing new ones (an on-demand or name edit never touches the Keychain).
    public var keysUnchanged: Bool {
        _ = secretRevision
        return initialPrivateKey != nil && sameSecrets
    }

    public var needsPrivateKey: Bool {
        _ = secretRevision; return privateKey == nil
    }

    /// Call only after the owner has successfully stored the profile and keys.
    public func markSaved() {
        initialDraft = draft; initialPrivateKey = privateKey; initialPresharedKeys = presharedKeys
        baselineRevision = secretRevision; initialOriginal = sourceProfile.original?.text
        hookChoice = .off; hooksRevokeRequested = false
    }

    /// Marks the draft saved only after the owner's asynchronous transaction succeeds. The callback must finish the whole
    /// persistence before it returns (a callback that only stages work would mark the draft clean too early). A throw
    /// keeps the draft, its baseline and its dirty state, so Cancel still sees the edits and a retry can succeed. An
    /// `EditorSaveUnconfirmed` error says the outcome is not known; any other error says the edit was not saved.
    public func save(
        using persist: (TunnelProfile, borrowing ParsedSecrets) async throws -> Void,
        describing describe: ((any Error) -> String)? = nil,
    ) async throws {
        guard !isSaving else { return }
        dropConnectedNetworkRequest()
        isSaving = true
        saveStage = .saving
        defer { isSaving = false }
        do {
            let profile = try validatedProfile()
            let secrets = try makeSecrets()
            try await persist(profile, secrets)
        } catch let error as EditorSaveUnconfirmed {
            saveStage = .unconfirmed(error.message)
            throw error
        } catch {
            saveStage = .failed(describe?(error) ?? Self.failureText(error))
            throw error
        }
        markSaved()
        saveStage = .saved
    }

    public func generateKeypair() {
        do {
            let key = try PrivateKey.generate()
            var bytes = try SecretBytes(zeroedCount: 32)
            try key.encode(into: &bytes)
            publicKey = try key.publicKey(); privateKey = EditorSecret(consume bytes)
            keyErrors.remove(.privateKey); secretRevision += 1; actionFailed = false; keyResetRevision += 1
        } catch { actionFailed = true }
    }

    public func setPrivateKey(_ text: borrowing SecretBytes) throws {
        do {
            let key = try PrivateKey(parsing: text, encoding: .base64)
            var bytes = try SecretBytes(zeroedCount: 32)
            try key.encode(into: &bytes)
            publicKey = try key.publicKey(); privateKey = EditorSecret(consume bytes)
            keyErrors.remove(.privateKey); secretRevision += 1
        } catch { keyErrors.insert(.privateKey); throw error }
    }

    public func setPresharedKey(_ text: borrowing SecretBytes, peerID: UUID) throws {
        guard let index = draft.peers.firstIndex(where: { $0.id == peerID }) else { return }
        do {
            let key = try PresharedKey(parsing: text, encoding: .base64)
            var bytes = try SecretBytes(zeroedCount: 32)
            try key.encode(into: &bytes)
            presharedKeys[peerID] = EditorSecret(consume bytes)
            if draft.peers[index].presharedReference == nil {
                draft.peers[index].presharedReference = .daemonStore(id: UUID())
            }
            keyErrors.remove(.presharedKey(peerID)); secretRevision += 1
        } catch { keyErrors.insert(.presharedKey(peerID)); throw error }
    }

    public func removePresharedKey(peerID: UUID) {
        guard let index = draft.peers.firstIndex(where: { $0.id == peerID }) else { return }
        presharedKeys[peerID] = nil; draft.peers[index].presharedReference = nil
        keyErrors.remove(.presharedKey(peerID)); secretRevision += 1; keyResetRevision += 1
    }

    /// For SecretField's buffer only; callers must not retain or log the returned text.
    public func privateKeyForField() -> String? {
        _ = secretRevision; return privateKey?.fieldText()
    }

    public func presharedKeyForField(peerID: UUID) -> String? {
        _ = secretRevision; return presharedKeys[peerID]?.fieldText()
    }

    public func addPeer(intent: PeerLinkIntent = .newLink) {
        do { try addPeer(intent: intent, generate: { try PresharedKey.generate() }); actionFailed = false }
        catch { actionFailed = true }
    }

    /// The generator is injectable inside the package so failures leave the draft untouched.
    package func addPeer(intent: PeerLinkIntent, generate: () throws -> PresharedKey) throws {
        var peer = PeerEditorDraft()
        peer.linkIntent = intent
        if intent == .newLink {
            let key = try generate()
            var bytes = try SecretBytes(zeroedCount: 32)
            try key.encode(into: &bytes)
            peer.presharedReference = .daemonStore(id: UUID())
            presharedKeys[peer.id] = EditorSecret(consume bytes)
            secretRevision += 1
        }
        draft.peers.append(peer)
    }

    /// Replaces a peer's key only after a complete new value has been generated.
    public func rotatePresharedKey(peerID: UUID) {
        guard let index = draft.peers.firstIndex(where: { $0.id == peerID }) else { return }
        do {
            let key = try PresharedKey.generate()
            var bytes = try SecretBytes(zeroedCount: 32)
            try key.encode(into: &bytes)
            presharedKeys[peerID] = EditorSecret(consume bytes)
            draft.peers[index].presharedReference = .daemonStore(id: UUID())
            keyErrors.remove(.presharedKey(peerID)); secretRevision += 1; keyResetRevision += 1; actionFailed = false
        } catch { actionFailed = true }
    }

    public func removePeer(id: UUID) {
        draft.peers.removeAll { $0.id == id }
        if presharedKeys.removeValue(forKey: id) != nil { secretRevision += 1 }
        keyErrors = keyErrors.filter { $0 != .presharedKey(id) }; keyResetRevision += 1
    }

    /// A validated public profile. The kept original text stays: an export applies the edits onto it.
    public func validatedProfile() throws -> TunnelProfile {
        guard canSave else { throw ConfigValidationError(diagnostics: diagnostics.map(\.diagnostic)) }
        var result = candidateProfile
        if isDirty {
            result.updatedAt = Date()
        }
        return result
    }

    /// Explicit buffer export to the owner's storage transaction, never a String.
    public func makeSecrets() throws -> ParsedSecrets {
        guard let privateKey else { throw ConfigurationError.invalidSecretReference }
        var packed = try SecretBytes(zeroedCount: 32 * (1 + draft.peers.filter { $0.presharedReference != nil }.count))
        try privateKey.write(into: &packed, offset: 0)
        var references: [SecretRef: Range<Int>] = [sourceProfile.secrets.privateKey: 0 ..< 32]
        var offset = 32
        for peer in draft.peers {
            if let ref = peer.presharedReference {
                guard let key = presharedKeys[peer.id] else { throw ConfigurationError.invalidSecretReference }
                try key.write(into: &packed, offset: offset); references[ref] = offset ..< offset + 32; offset += 32
            }
        }
        return try ParsedSecrets(bytes: consume packed, references: references)
    }

    package func hasPresharedKey(_ id: UUID) -> Bool {
        _ = secretRevision; return presharedKeys[id] != nil
    }

    private func applyIOSOnDemand() {
        let policy = iosOnDemand.resolved(against: initialDraft.onDemand)
        guard draft.onDemand != policy else { return }
        draft.onDemand = policy
        draft.onDemandForm = MacOnDemandForm(policy: policy)
    }

    private func privateKeyCopy() throws -> SecretBytes {
        guard let privateKey else { throw ConfigurationError.invalidSecretReference }
        return try privateKey.copy()
    }

    private var sameSecrets: Bool {
        guard secretRevision != baselineRevision else { return true }
        let samePrivate: Bool = if let privateKey, let initialPrivateKey {
            privateKey.equals(initialPrivateKey)
        } else {
            privateKey == nil && initialPrivateKey == nil
        }
        return samePrivate && presharedKeys.keys == initialPresharedKeys.keys && presharedKeys.allSatisfy { id, key in
            initialPresharedKeys[id].map { key.equals($0) } ?? false
        }
    }
}

// MARK: - Connected network

package extension ProfileEditorModel {
    /// Reads the connected network for the on-demand list as it is shown now. Nil when the answer comes too late to be added:
    /// the Wi-Fi rule changed, a save started, the editor closed or a newer request was made. A network added to the other
    /// kind of list would mean the opposite of what was asked.
    func readConnectedNetwork(_ read: () async -> ConnectedNetworkReading) async -> ConnectedNetworkReading? {
        dropConnectedNetworkRequest()
        let request = networkRequest, rule = wifiRules
        let reading = await read()
        guard request == networkRequest, !isSaving, rule == wifiRules else { return nil }
        return reading
    }

    func dropConnectedNetworkRequest() {
        networkRequest += 1
    }

    /// The Wi-Fi switch and match of both platforms' forms.
    private var wifiRules: [String] {
        ["\(iosOnDemand.wifi) \(iosOnDemand.match)", "\(draft.onDemandForm.wifi) \(draft.onDemandForm.match)"]
    }
}

// MARK: - Edit as Text

public extension ProfileEditorModel {
    /// Whether the form can be written as a WireGuard file without losing anything typed: a key is present and every field
    /// parses. Edit as Text is offered only then.
    var canEditAsText: Bool {
        !hasFieldErrors
    }

    /// The tunnel as a WireGuard file, keys included, for the Edit as Text buffer. The caller owns the String only while
    /// the text view shows it and drops it on return, close and deactivation; it must never be logged or retained.
    func configurationTextForEditing() throws -> String {
        try configurationForEditing().text
    }

    /// The text of `configurationTextForEditing()`: what an export would write, so the imported file's comments and unused lines
    /// are there with the form's edits in place, always with plain line feeds and no byte-order mark. The second value is true
    /// when the edits cannot be put into the imported file, so the text lacks those lines.
    package func configurationForEditing() throws -> (text: String, omitsOriginalLines: Bool) {
        let plan = planWgQuickExport(candidateProfile)
        let restored = try restoreWgQuickPlan(plan, secrets: makeSecrets())
        let whole = restored.bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }.replacingOccurrences(of: "\r\n", with: "\n")
        return (whole.hasPrefix("\u{FEFF}") ? String(whole.dropFirst()) : whole, plan.fidelity.omitsOriginalLines)
    }

    /// Replaces the interface, exclusions and servers with those of a WireGuard file, as Edit as Text's return to the form and
    /// its Save do. Name, protection, on-demand and start-up stay from the form; a server whose public key is unchanged keeps its
    /// identity and preshared key reference. `bytes` is wiped. Throws the parser's problems and changes nothing on failure;
    /// returns the parser's warnings (removed commands and settings).
    @discardableResult
    func applyConfigurationText(_ bytes: inout [UInt8]) throws(ConfigParseError) -> [ConfigDiagnostic] {
        // The file carries no name; the form's name is kept, so the parser gets a fixed valid one.
        let parsed = try parseWgQuick(&bytes, name: "Tunnel")
        let earlierExclusions = draft.exclusions
        do {
            let profile = parsed.profile
            let key = try parsed.secrets.withKey(profile.secrets.privateKey) { try EditorSecret(SecretBytes(copying: $0)) }
            var next = draft
            // DNS first: its host-route sync must not touch the servers the text supplies.
            next.dns = profile.interface.dns.map(\.stringRepresentation).joined(separator: ", ")
            next.addresses = profile.interface.addresses.map(\.stringRepresentation).joined(separator: ", ")
            next.listenPort = profile.interface.listenPort.map(String.init) ?? ""
            next.mtu = profile.interface.mtu.map(String.init) ?? ""
            next.searchDomains = profile.interface.searchDomains.joined(separator: ", ")
            next.exclusions = profile.exclusions.entries.map(\.text)
            next.installsNoRoutes = profile.interface.installsNoRoutes
            var keys: [UUID: EditorSecret] = [:]
            let known = Dictionary(draft.peers.map { (Self.entered($0.publicKey), $0) }) { first, _ in first }
            next.peers = try profile.peers.map { peer in
                let existing = known[peer.publicKey.base64]
                var item = PeerEditorDraft(id: existing?.id ?? UUID())
                item.linkIntent = .existingServer
                item.publicKey = peer.publicKey.base64
                item.endpoint = peer.endpoint?.stringRepresentation ?? ""
                item.allowedIPs = AllowedIPsModel(peer.allowedIPs.map(\.stringRepresentation))
                item.keepalive = peer.persistentKeepalive.map(String.init) ?? ""
                if let reference = profile.secrets.presharedKeys[peer.publicKey] {
                    item.presharedReference = existing?.presharedReference ?? .daemonStore(id: UUID())
                    keys[item.id] = try parsed.secrets.withKey(reference) { try EditorSecret(SecretBytes(copying: $0)) }
                }
                return item
            }
            next.settleDNS()
            draft = next
            hookConversionNotes = []
            sourceProfile.hooks = profile.hooks // hooks are kept with the text; they run only after consent (see `hookChoice`)
            draft.hooks = profile.hooks
            publicKey = profile.interface.publicKey; privateKey = key; presharedKeys = keys
            // What the user saw and saved is what exports: the kept original is rebuilt from this text (keys as placeholders),
            // pointed at the references the form holds. None is kept when the text cannot be stored as an original.
            sourceProfile.original = profile.original?.retargeted(from: profile.secrets, to: candidateProfile.secrets)
            keyErrors = []; secretRevision += 1; keyResetRevision += 1
        } catch { throw ConfigParseError.diagnostics([ConfigDiagnostic(severity: .error, code: .invalidKey)]) }
        var parserOnly: Set<ConfigDiagnostic.Code> = [.ignoredHook, .unsupportedSetting, .unknownKey, .amneziaField]
        // The exclusions the form already had are no news; ones the text brought or changed are.
        if draft.exclusions != earlierExclusions { parserOnly.insert(.exclusionsInComment) }
        return parsed.diagnostics.filter { $0.severity == .warning && parserOnly.contains($0.code) }
    }
}
