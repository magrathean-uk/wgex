// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// The seam reports the last successfully loaded policy; verificationStatus carries
/// uncertainty because PacketFilterPolicy has no unknown case. Routes/DNS/engine
/// verification is still the controller's responsibility before claiming protection.
public actor PolicyEnforcer: DaemonPolicyManaging {
    private let canaryProbe: (@Sendable () async throws -> Void)?
    private var profile: TunnelProfile?
    internal let runner: PFCtl
    package let lifecycle: PFTokenLifecycle
    internal private(set) var context: PFContext
    internal private(set) var modifiers: PFModifiers
    internal private(set) var loadedPolicy: PacketFilterPolicy = .disconnected
    /// The anchor holds the fail-safe block-all text of `loadBlocking`, whatever the modifiers say now.
    private var loadedFailSafe = false
    package var token: String?
    package var needsReferenceCheck: Bool
    internal let slot = SerialOperationSlot()
    private var loadedText: String?
    private var appliedText: String?
    internal private(set) var loadedCanonical: [String] = []
    private var referenceTick = 0
    package var stockCheckedForApply = false
    /// Interfaces that may still hold state from a connected split IPv4 pass.
    internal var splitIPv4StateInterfaces: Set<PFInterface> = [], outsideIPv6States = PFOutsideIPv6Ledger()
    internal var blockingInterfaces: Set<PFInterface> = []
    /// Interfaces a sign-in window let traffic out on; its connections there end with the next blocking rules, also when the
    /// Mac moved to another interface meanwhile.
    internal var signInInterfaces: Set<PFInterface> = []
    /// The stateful passes the anchor may hold (nil: unknown), and the kill of states by source address they leave pending.
    internal var committedStatefulPasses: Set<String>?, latestStatefulPasses: Set<String>?
    /// The interface flush that a pending kill asks for has run once, with no address to kill by yet.
    internal var pendingFlushDone = false
    internal var sourceKillPending = false, sourceKillAddresses: Set<PFAddress> = [], underlayAddresses: [PFAddress] = []
    internal private(set) var underlayIdentity: PFUnderlayIdentity?
    /// Something ahead of WGEX's anchor can pass traffic (error 308). It changes what is claimed, never what is loaded: once
    /// seen it stays until a run of the main rule set check finds nothing, whatever applies and repairs happen meanwhile.
    internal var earlierPassSeen = false
    /// pf does not evaluate WGEX's rules: the main rule set no longer calls `anchor "com.apple/*"`, or packet filtering is off.
    /// Like `earlierPassSeen` it changes what is claimed, never what is loaded or let go of; it stays until a clean check.
    internal var evaluationLostSeen = false
    /// An apply re-runs the check after it measures, so its measurement does not take the last run's word for it.
    internal var earlierRechecking = false
    internal var blockingUnderlayIdentity: PFUnderlayIdentity?
    /// A previous process's reference or attempt was journalled; cleared once a recovery load is verified (M1-20).
    internal var recovering: Bool
    /// The main ruleset lacks `nat-anchor "com.apple/*"` (custom pf.conf): listed ports keep the DEC-126 bound-only form.
    private var natAnchorMissing = false
    internal var nat = PFNATLedger()
    internal var dnsStates = PFDNSStateLedger(), journalledDNS: [String] = [] // Physical resolver passes (dnsfree High 1).
    internal let journal: any PFTokenJournalling
    /// The recovery record as last written (M08-T19).
    internal var journalledNAT: [String] = [], journalledInterfaces: [String] = []
    internal var journalledEmptyPending = false
    /// A disconnect is on its way to the empty anchor (M08-T19); journalled before its blocking load.
    internal private(set) var emptyPending = false
    /// The record keeps what it held until a disconnect proves the empty anchor (M08-T19 R1, R2 rule 3): from a stop's
    /// `.disconnecting` with translation, and from a restart whose journal named sources or a pending disconnect.
    internal var retainingNAT = false
    /// The underlay's physical IPv4 address, which the nat rule's `(en0:0)` does not name (T18 review Medium 2).
    internal private(set) var natAddress: String?
    /// The seam that enables the inert IPv6 listed-port translation (DEC-189), set once by the initialiser, and whether
    /// the last modifiers would translate IPv6 listed ports that the inert translation keeps in the tunnel.
    internal var ipv6PortTranslation: Bool, ipv6PortTranslationHeldBack = false
    /// Immediate attempts at a state kill before the apply fails closed (M08-T18 R1).
    package static let stateKillAttempts = 3
    /// Attempts at the blocking load before the fail-closed path leaves the anchor as it is (M08-T18 R3).
    package static let blockingLoadAttempts = 3
    public internal(set) var verificationStatus: PFVerificationStatus = .unknown
    public internal(set) var siblingAnchors = ""

    public init(
        runner: PFCtl,
        journal: any PFTokenJournalling,
        context: PFContext,
        modifiers: PFModifiers = PFModifiers(),
        canaryProbe: (@Sendable () async throws -> Void)? = nil,
        bootSession: UUID? = nil,
        onExternalRelease: @escaping @Sendable () -> Void = {},
        ipv6PortTranslation: Bool = false,
    ) throws {
        self.canaryProbe = canaryProbe; self.ipv6PortTranslation = ipv6PortTranslation
        self.runner = runner; self.context = context; self.modifiers = Self.gatedModifiers(modifiers, translating: ipv6PortTranslation)
        lifecycle = try PFTokenLifecycle(
            runner: runner,
            journal: journal,
            bootSession: bootSession,
            onExternalRelease: onExternalRelease,
        )
        self.journal = journal
        let state = try journal.readState()
        token = state.token
        // Journalled sources (on their interfaces, M08-T19) and resolvers are killed after the recovery's blocking replacement.
        (nat, dnsStates, journalledDNS) = Self.restoredLedgers(state)
        journalledNAT = state.natSources ?? []; journalledInterfaces = state.natInterfaces ?? []
        emptyPending = state.emptyPending == true; journalledEmptyPending = emptyPending
        // Rule 3: the startup recovery, `.error` included, keeps the record until the disconnect's verified clean-up.
        retainingNAT = state.needsNATRecovery
        needsReferenceCheck = state.token != nil || state.attempt != nil || state.needsNATRecovery
        recovering = needsReferenceCheck
    }

    public func configure(context: PFContext, modifiers: PFModifiers) async throws {
        try await slot.acquire(); defer { slot.release() }
        try configureContext(context, modifiers: modifiers)
    }

    private func configureContext(_ context: PFContext, modifiers: PFModifiers) throws {
        self.context = context; self.modifiers = Self.gatedModifiers(modifiers, translating: ipv6PortTranslation)
        if let loadedText, let (phase, effectiveModifiers, effectiveContext) = try? model(for: loadedPolicy),
           (try? PacketFilterRenderer.render(phase: phase, modifiers: effectiveModifiers, context: effectiveContext)) ==
           loadedText
        {
            return
        }
        loadedText = nil
        verificationStatus = .unknown
    }

    public func current() async -> PacketFilterPolicy {
        loadedPolicy
    }

    /// Whether the loaded text really ends in `block all` (S2): the fail-safe load always does; otherwise the loaded phase
    /// with the current modifiers decides, so a kill-switch-off failure state, which blocks nothing, reports false.
    public func blocksTraffic() async -> Bool {
        if loadedFailSafe { return true }
        guard loadedPolicy != .disconnected else { return false }
        guard let (phase, effectiveModifiers, _) = try? model(for: loadedPolicy) else { return true }
        return PacketFilterRenderer.blocks(phase: phase, modifiers: effectiveModifiers)
    }

    public func apply(_ policy: PacketFilterPolicy) async throws(DaemonFailure) {
        try await slot.acquirePort(); defer { slot.release() }
        #if WGEX_LAB_BUILD
            defer { DaemonDiagnostics.verifier(verificationStatus) }
        #endif
        verificationStatus = .unknown
        loadedText = nil
        earlierRechecking = true; defer { earlierRechecking = false }
        do {
            do { try await applyLoaded(policy) }
            catch {
                await failClosed(emptyTarget: policy == .disconnected)
                throw error
            }
            try await checkEarlierRules(after: policy)
        } catch let failure as DaemonFailure where failure.kind == .pfCanaryFailed {
            appliedText = nil; verificationStatus = .unknown
            throw failure
        } catch DaemonFailure.pfDeadline {
            appliedText = nil; verificationStatus = .unknown
            throw .portTimedOut
        } catch let failure as DaemonFailure where failure.kind == .pfProcess {
            let code = failure.systemStatus ?? 5
            appliedText = nil; verificationStatus = .unknown
            #if WGEX_LAB_BUILD
                DaemonDiagnostics.log(DaemonFailure.pfProcess(code), context: "pf apply")
            #endif
            throw .portSystem(code: code)
        } catch {
            appliedText = nil; verificationStatus = .unknown
            #if WGEX_LAB_BUILD
                DaemonDiagnostics.log(error, context: "pf apply")
            #endif
            throw .portSystem(code: 5)
        }
    }

    /// Called with a baseline captured before the liveness monitor sends its canary.
    /// A read-back change, missing stock anchor or non-incrementing counter invalidates trust.
    public func verifyCanary(after baseline: UInt64) async throws -> UInt64 {
        try await slot.acquire(); defer { slot.release() }
        #if WGEX_LAB_BUILD
            defer { DaemonDiagnostics.verifier(verificationStatus) }
        #endif
        guard let loadedText, !loadedText.isEmpty else {
            verificationStatus = .unknown
            throw DaemonFailure.pfVerification
        }
        verificationStatus = .unknown
        do { return try await measureCanary(after: baseline, checkingEnabled: true) }
        catch { appliedText = nil; throw error }
    }

    public func verification() async -> PFVerificationStatus {
        verificationStatus
    }

    /// Another program's rule ahead of WGEX's anchor can pass traffic (308): the rules are loaded, but no protection is claimed.
    public func earlierPassRule() async -> Bool {
        earlierPassSeen
    }

    /// The packet filter does not evaluate WGEX's rules (stock anchor missing, or pf off): nothing can be claimed.
    public func evaluationLost() async -> Bool {
        evaluationLostSeen
    }

    /// The text the verifier measures, or nil while the phase is unknown (tests only, M08-T18 R4).
    package func verifierText() async -> String? {
        loadedText
    }

    /// Listed ports cannot be translated because the main ruleset has no nat-anchor; they stay bound-only (DEC-126).
    public func portTranslationUnavailable() async -> Bool {
        natAnchorMissing && (modifiers.portNAT != nil || modifiers.portNAT6 != nil) && !modifiers.exclusionPorts.isEmpty
    }

    public func configureProfile(_ profile: TunnelProfile) async throws {
        try await slot.acquire(); defer { slot.release() }
        self.profile = profile
    }

    public func setModifiers(_ modifiers: PolicyModifiers) async throws {
        try await slot.acquire(); defer { slot.release() }
        verificationStatus = .unknown
        underlayIdentity = PFUnderlayIdentity(modifiers.underlay)
        natAddress = modifiers.underlay.ipv4Address
        underlayAddresses = modifiers.underlay.interfaceAddresses.compactMap { try? PFAddress($0) }
        defer { invalidateRenumberedTranslation() }
        let portNAT6 = gatedIPv6PortNAT(profile, modifiers) // nil, and nothing held back, without an underlay
        guard let name = primaryInterface(modifiers.underlay)
        else { return try configureNoUnderlay(modifiers) }
        let (nextContext, nextModifiers) = try PFPolicyModel.configuredProfile(
            profile, modifiers, underlayName: name, consoleUID: context.consoleUID, portNAT6: portNAT6,
        )
        try configureContext(preserveLabContext(nextContext, original: context), modifiers: nextModifiers)
    }

    /// Same-subnet renumbering leaves the rendered text equal, so the next apply must not keep the loaded text: it
    /// reloads, and the ledger then kills the states that still translate to the old address (T18 review Medium 2).
    private func invalidateRenumberedTranslation() {
        guard nat.addressChanged(natAddress) else { return }
        loadedText = nil; appliedText = nil; verificationStatus = .unknown
    }

    private func configureNoUnderlay(_ modifiers: PolicyModifiers) throws {
        let next = try PFContext(underlay: PFInterface("lo0"), consoleUID: modifiers.consoleUID ?? context.consoleUID)
        // As in `configuredProfile`: losing the network never turns a kill switch on. The tunnel-range and IPv6 blocks have no
        // interface to hold on and no default route to leave by, so only the DNS blocks remain with the kill switch off.
        let killSwitch = modifiers.lockdown || (profile?.protection.killSwitchInForce ?? true)
        try configureContext(
            preserveLabContext(next, original: context), modifiers: PFModifiers(canary: .loopback, killSwitch: killSwitch),
        )
    }

    public func verifyEvaluation() async throws {
        try await slot.acquire(); defer { slot.release() }
        #if WGEX_LAB_BUILD
            defer { DaemonDiagnostics.verifier(verificationStatus) }
        #endif
        guard loadedPolicy != .disconnected else { return }
        guard let loadedText, !loadedText.isEmpty else { throw DaemonFailure.pfVerification }
        verificationStatus = .unknown
        guard let canaryProbe else {
            verificationStatus = .unknown
            throw DaemonFailure.integrationNotImplemented("pf canary sender")
        }
        do {
            referenceTick = (referenceTick + 1) % 6
            if referenceTick == 0 {
                token = try await lifecycle.reconcile(force: true)
                guard token != nil else { throw DaemonFailure.pfToken }
                if !nat.section.isEmpty {
                    try await runner.verifyNAT(loadedText)
                }
                try await verifyStockAnchor(inspectingEarlier: true)
            }
            let baseline = try await freshCanaryBaseline()
            try await sendCanary(canaryProbe)
            _ = try await measureCanary(after: baseline, checkingEnabled: false)
            if earlierPassSeen {
                verificationStatus = .unknown
                throw DaemonFailure(code: .pfEarlierPass)
            }
        } catch let failure as DaemonFailure where failure.kind == .pfEarlierPass {
            verificationStatus = .unknown
            throw failure
        } catch {
            appliedText = nil; verificationStatus = .unknown
            throw error
        }
    }
}

internal extension PolicyEnforcer {
    func loadBlockingReplacement() async throws {
        if let failure = await loadBlocking().first {
            throw failure
        }
    }

    /// The one way to (b) (M08-T18 R4): apply recovery, token acquisition, liveness repair, a disconnect from translation.
    /// Sources that may be installed are pending first. The whole blocking text is loaded atomically and read back, up
    /// to `attempts` times (only the fail-closed recovery retries); if all fail the anchor stays as last loaded (c). Then
    /// the NAT states are cleaned and read back. Only then does the verifier get the text, so no canary can report
    /// blocked over a translation state that may still pass. Returns every error; none means (b) with clean states.
    /// M08-T19d: after a release whose outcome could not be read back (pf may be disabled), the reference is re-proven or
    /// replaced first, so pf evaluates the text; a reference read that still fails loads nothing, the anchor as last loaded.
    func loadBlocking(attempts: Int = 1, checkingEvaluation: Bool = false) async -> [any Error] {
        if token == nil {
            do { token = try await lifecycle.reproveUnknownOwnership() } catch { return [error] }
        }
        verificationStatus = .unknown; loadedText = nil; appliedText = nil
        nat.failed()
        let safeModifiers = PFModifiers(allowLAN: false, ipv6Underlay: modifiers.ipv6Underlay, canary: modifiers.canary)
        let text: String
        do { text = try PacketFilterRenderer.render(phase: .error, modifiers: safeModifiers, context: context) }
        catch { return [error] }
        var errors: [any Error] = []
        attemptStatefulPasses(text)
        for _ in 0 ..< attempts {
            do { try await runner.load(text, verifyNAT: nat.involved); errors = []; break }
            catch { errors.append(error) }
        }
        guard errors.isEmpty else { return errors }
        labRecordLoaded(text)
        commitStatefulPasses(text)
        nat.record(text, sources: [])
        loadedPolicy = .error; loadedFailSafe = true; loadedCanonical = PacketFilterReadback.canonicalFilter(text)
        recoveryStep(.rendered)
        if checkingEvaluation {
            errors += await evaluationErrors()
        }
        errors += await cleanNATStates()
        errors += await killBlockingStates()
        if errors.isEmpty {
            loadedText = text; appliedText = text
        }
        return errors
    }

    func checkedModel(for policy: PacketFilterPolicy) async throws -> (PFPhase, PFModifiers, PFContext) {
        let translates = (modifiers.portNAT != nil && modifiers.canary == .ipv4)
            || (modifiers.portNAT6 != nil && modifiers.canary != .loopback)
        if case .connected = policy, translates, !modifiers.exclusionPorts.isEmpty {
            natAnchorMissing = try await !runner.natAnchorPresent()
        }
        #if WGEX_LAB_BUILD
            if natAnchorMissing {
                DaemonDiagnostics.log(DaemonFailure.pfVerification, context: "pf nat-anchor missing; ports stay bound-only")
            }
        #endif
        return try model(for: policy)
    }

    /// The fail-closed invariant (M08-T18 R3, R4). At every moment the anchor holds one of:
    /// (a) a complete rendered ruleset (connected: nat, blocks A and B, guards, final drop), loaded and read back;
    /// (b) the blocking ruleset: the final drop, no nat, no route-to, reply-to, tag or tagged;
    /// (c) whatever was last loaded, untouched, with the phase reported failed (no loaded text, status unknown).
    /// The anchor changes only by an atomic load of a whole rendered text (no flush, no partial rule surgery), so it is
    /// never emptied while translation may remain. Recovery moves to (b) through `loadBlocking`; a loaded text, which a
    /// later canary may measure as blocked (never protected), stays only for (b) proven evaluated with clean states.
    func failClosed(emptyTarget: Bool) async {
        // A failed empty load is not proven empty (R1): it is a pending disconnect, journalled before (b), which the retry
        // or a restart finishes. Only an anchor no blocking load can reach stays unproven, the apply failed, the record kept.
        if emptyTarget {
            if !emptyPending {
                emptyPending = true
                try? persistNATRecovery()
            }
            // Rule 1 (R2): (b) is loaded only under a held reference, so pf enforces it. A disconnect that holds none (a
            // `.disconnected` re-applied after a completed one, or one whose release took effect before a later step of it
            // failed, M08-T19b) takes it first; without it the anchor keeps its last load.
            if token == nil {
                guard let acquired = try? await lifecycle.acquire() else { return }
                token = acquired
                // M08-T19b R1: a reference whose release could not be read back was re-proven or replaced just now; the
                // blocking load still waits until pf is confirmed to evaluate the anchor under it.
                guard await evaluationErrors().isEmpty else { return }
            }
        }
        // A pending disconnect may have committed the empty text: back to (b) as well, unless the anchor still holds the
        // verified (b) with clean states that this apply published.
        guard nat.involved || emptyPending || withdrawnStatesPending || sourceKillRunnable else { return }
        if !nat.involved, !withdrawnStatesPending, !sourceKillRunnable, let loadedText, !loadedText.isEmpty {
            return
        }
        let errors = await loadBlocking(attempts: Self.blockingLoadAttempts, checkingEvaluation: true)
        #if WGEX_LAB_BUILD
            for error in errors {
                DaemonDiagnostics.log(error, context: "pf fail-closed")
            }
        #endif
    }

    /// The child read-back does not show that pf evaluates the anchor: pf must be enabled and the main ruleset must
    /// call com.apple/*. Neither is repaired here (no `-e`, no main ruleset load); either failure reports failed.
    func evaluationErrors() async -> [any Error] {
        do {
            guard try await runner.isEnabled() else { evaluationLostSeen = true; return [DaemonFailure.pfVerification] }
            try await verifyStockAnchor()
            return []
        } catch { return [error] }
    }

    func applyLoaded(_ policy: PacketFilterPolicy) async throws {
        let (phase, effectiveModifiers, effectiveContext) = try await checkedModel(for: policy)
        let text = try PacketFilterRenderer.render(phase: phase, modifiers: effectiveModifiers, context: effectiveContext)
        guard !text.isEmpty else {
            return try await disconnect(policy, context: effectiveContext, modifiers: effectiveModifiers)
        }
        // A stop leaves translation at `.disconnecting` (R1), or with lockdown on at `.lockdown` (M08-T19c): the record keeps
        // A until the disconnect, or the lockdown teardown (`finishTeardown`), has finished.
        if phase == .disconnecting || phase == .lockdown, nat.involved || !journalledNAT.isEmpty {
            retainingNAT = true
        }
        if needsReferenceCheck || token == nil {
            try await loadBlockingReplacement()
        }
        if !stockCheckedForApply, canaryProbe == nil || token == nil || needsReferenceCheck {
            // Where protection is claimed the missing anchor refuses; a blocking text is loaded all the same.
            if Self.claims(policy) { try await verifyStockAnchor() } else { try await noteStockAnchor() }
        }
        stockCheckedForApply = false
        try await verifyRestoredToken()
        if token == nil {
            token = try await lifecycle.acquire()
        }
        let natRules = PacketFilterRenderer.natRules(phase: phase, modifiers: effectiveModifiers, context: effectiveContext)
        nat.use(natRules)
        let splitUnderlay = PFPolicyModel.splitIPv4Underlay(phase: phase, modifiers: effectiveModifiers, context: effectiveContext)
        let reloaded = try await loadTransition(
            text, natSources: natRules.map(\.source), splitIPv4Underlay: splitUnderlay,
            physicalDNS: PacketFilterRenderer.physicalResolvers(phase: phase, modifiers: effectiveModifiers, context: effectiveContext),
            outsideIPv6: PFPolicyModel.outsideIPv6Pass(phase: phase, modifiers: effectiveModifiers, context: context),
        )
        // The table is written only when a rule refers to it (kill switch off at `.disconnecting` renders none), so there is
        // nothing in the kernel to read back for such a text.
        if text.contains("table <\(PacketFilterRenderer.tunnelTable(effectiveContext))>") {
            try await runner.verifyTunnelTable(effectiveContext)
        }
        try await updateStateKills(phase: phase, context: effectiveContext, modifiers: effectiveModifiers, enforcing: true)
        // A reference holds a ruleset that is not blocking (connecting, connected, captive): the disconnect or recovery the
        // record was kept for is over. A blocking phase (the stop's, `.error`, `.lockdown`) keeps it (R2 rule 3).
        if emptyPending || retainingNAT, ![PFPhase.disconnecting, .error, .lockdown].contains(phase) {
            emptyPending = false; retainingNAT = false
            try? persistNATRecovery()
        }
        try await completeApply(policy, text: text, reloaded: reloaded)
    }

    /// The one ordering to the empty anchor (M08-T19 R2), taken by every `.disconnected` apply: both stop paths, the
    /// periodic and the user's retry, a re-applied `.disconnected` and the startup recovery's disconnect.
    /// 1. Token last: the reference is released only after the empty text is committed and read back and the NAT
    ///    clean-up is verified; until then it is held, so any blocking text loaded on the way is enforced.
    /// 2. Never unknown on an unproven anchor: the pending disconnect, the sources and their interfaces are journalled
    ///    before anything changes; a failed step leaves (b) under the held reference or the last load (c), and the apply
    ///    fails (`failClosed`), so the controller publishes failed and its periodic retry runs this again.
    /// 3. The record shrinks only once the disconnect has finished.
    /// A healthy disconnect from the stop's verified blocking text with no translation runs the commands main ran: the
    /// empty commit, its read-back and the release.
    func disconnect(_ policy: PacketFilterPolicy, context: PFContext, modifiers: PFModifiers) async throws {
        // Translation was in play: the empty load reads `-sn` back too, flushed (M08-T15 section 2).
        let translated = nat.involved || retainingNAT || !journalledNAT.isEmpty || emptyPending
        if token != nil || translated || needsReferenceCheck {
            emptyPending = true
            try persistNATRecovery()
        }
        // (b) with verified clean NAT states first while translation may remain or the reference must be re-proven.
        if needsReferenceCheck || nat.involved {
            try await loadBlockingReplacement()
        }
        if !stockCheckedForApply, canaryProbe == nil || token == nil || needsReferenceCheck {
            try await noteStockAnchor() // letting go is never held back by what the check finds
        }
        stockCheckedForApply = false
        try await verifyRestoredToken()
        let reloaded = try await loadTransition("", natSources: [], readingNAT: translated)
        try await updateStateKills(phase: .disconnected, context: context, modifiers: modifiers, enforcing: false)
        try await releaseOwnedToken()
        if emptyPending || retainingNAT {
            emptyPending = false; retainingNAT = false
            try? persistNATRecovery()
        }
        earlierPassSeen = false; evaluationLostSeen = false // nothing is claimed with the empty anchor
        try await completeApply(policy, text: "", reloaded: reloaded)
    }

    /// A release that took effect leaves no reference, whatever failed after it (M08-T19b): the enforcer keeps the token
    /// only while the lifecycle still holds it, so `failClosed` takes a new reference before any blocking load instead
    /// of loading rules that pf, disabled by the last release, would not evaluate. A release whose outcome could not be
    /// read back leaves ownership unknown (R1), which counts as no reference as well.
    func releaseOwnedToken() async throws {
        guard let owned = token else { return }
        do { try await lifecycle.release(owned) }
        catch {
            token = await lifecycle.heldToken
            throw error
        }
        token = nil
    }

    private func completeApply(_ policy: PacketFilterPolicy, text: String, reloaded: Bool) async throws {
        loadedPolicy = policy; loadedText = text; loadedFailSafe = false
        loadedCanonical = PacketFilterReadback.canonicalFilter(text)
        verificationStatus = text.isEmpty ? .unprotected : evaluationLostSeen ? .unknown : .rulesVerified
        if !text.isEmpty, let canaryProbe {
            do {
                // A reload starts the rule's count at zero; a kept text needs a fresh count.
                let baseline: UInt64 = if reloaded { 0 } else { try await freshCanaryBaseline() }
                try await sendCanary(canaryProbe)
                _ = try await measureCanary(after: baseline, checkingEnabled: false)
            } catch {
                // A blocking text only tightens: when pf does not evaluate it at all, that is what is reported, not a failed stop.
                guard !Self.claims(policy), let failure = error as? DaemonFailure,
                      failure.kind == .pfVerification || failure.kind == .pfCanaryFailed, await evaluationLostNow() else { throw error }
                verificationStatus = .unknown
            }
        }
    }

    /// A positive canary measures both the calling stock anchor and the loaded ordered rules.
    func loadTransition(
        _ text: String, natSources: [PFAddress], readingNAT: Bool = false, splitIPv4Underlay: PFInterface? = nil,
        physicalDNS: [PFResolver] = [], outsideIPv6: PFOutsideIPv6Pass? = nil,
    ) async throws -> Bool {
        if !text.isEmpty, canaryProbe != nil, text == appliedText {
            recoveryStep(.kept)
            return false
        }
        // The anchor is about to change: the verifier holds no text until this load completes.
        let previousSplitInterfaces = text == appliedText ? [] : splitIPv4StateInterfaces
        appliedText = nil; loadedText = nil
        nat.attempt(natSources); dnsStates.attempt(physicalDNS); outsideIPv6States.attempt(outsideIPv6)
        attemptStatefulPasses(text)
        // Journalled before the commit that may install them, so a crash leaves them for the restart to kill.
        try persistNATRecovery(); try persistDNSRecovery()
        // A disconnect's empty load reads `-sn` back too: it must show the nat ruleset flushed (M08-T15 section 2).
        let verifyNAT = nat.needsNATReadBack(text) || readingNAT
        if let splitIPv4Underlay {
            // The commit can install the pass even if read-back fails.
            splitIPv4StateInterfaces.insert(splitIPv4Underlay)
        }
        if !text.isEmpty, canaryProbe != nil {
            try await runner.command(["-o", "none", "-n", "-a", PacketFilterRenderer.anchor, "-f", "-"], input: text)
            try await runner.command(["-o", "none", "-a", PacketFilterRenderer.anchor, "-f", "-"], input: text)
            // The canary measures the filter section only; translation is read back here.
            if verifyNAT {
                try await runner.verifyNAT(text)
            }
        } else {
            try await runner.load(text, verifyNAT: verifyNAT)
        }
        labRecordLoaded(text)
        commitStatefulPasses(text)
        try await killReplacedNATStates(text, sources: natSources)
        try await killSplitIPv4States(on: previousSplitInterfaces)
        try await killWithdrawnIPv6States(recording: outsideIPv6)
        try await killWithdrawnDNSStates(recording: physicalDNS)
        if let splitIPv4Underlay {
            splitIPv4StateInterfaces.insert(splitIPv4Underlay)
        }
        appliedText = text
        recoveryStep(.rendered)
        return true
    }

    func model(for policy: PacketFilterPolicy) throws -> (PFPhase, PFModifiers, PFContext) {
        try PFPolicyModel.effective(policy, context: context, modifiers: modifiers, natAnchorMissing: natAnchorMissing)
    }
}
