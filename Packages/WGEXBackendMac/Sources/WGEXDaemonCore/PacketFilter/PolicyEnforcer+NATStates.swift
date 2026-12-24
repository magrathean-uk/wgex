// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// State clean-up and the journal's NAT recovery record (M08-T15 section 2, M08-T18, M08-T19).
internal extension PolicyEnforcer {
    /// Bound states can outlive their original rule. Clear them under the replacement rules before publishing it.
    func killSplitIPv4States(on interfaces: Set<PFInterface>) async throws {
        for interface in interfaces.sorted(by: { $0.name < $1.name }) {
            try await runner.killStates(.interface(interface))
            splitIPv4StateInterfaces.remove(interface)
        }
    }

    /// States that a withdrawn pass left behind and no kill has ended yet: a failed apply then falls back to the blocking load.
    var withdrawnStatesPending: Bool {
        !splitIPv4StateInterfaces.isEmpty || !dnsStates.pending.isEmpty || !outsideIPv6States.pending.isEmpty
    }

    /// Records the "allow IPv6 outside" pass the committed text holds and ends the states of one it withdrew or narrowed. A
    /// failed kill stays pending, fails the apply and is retried by the fail-closed blocking load.
    func killWithdrawnIPv6States(recording pass: PFOutsideIPv6Pass?) async throws {
        outsideIPv6States.record(pass)
        for interface in outsideIPv6States.pending.sorted(by: { $0.name < $1.name }) {
            try await runner.killStates(.interface(interface))
            outsideIPv6States.markClean(interface)
        }
    }

    /// The ledgers a previous process journalled (M08-T19, dnsfree review High 1), their states pending, and the resolver
    /// record as read.
    static func restoredLedgers(_ state: PFTokenState) -> (PFNATLedger, PFDNSStateLedger, [String]) {
        var nat = PFNATLedger(), dns = PFDNSStateLedger()
        nat.restore(
            (state.natSources ?? []).compactMap { try? PFAddress($0) },
            interfaces: (state.natInterfaces ?? []).compactMap { try? PFInterface($0) },
        )
        dns.restore((state.dnsDestinations ?? []).compactMap { try? PFAddress($0) })
        return (nat, dns, state.dnsDestinations ?? [])
    }

    /// The blocking load's state clean-up after the NAT states: the split IPv4 interfaces, the "allow IPv6 outside" pass, then
    /// every resolver it withdrew. Each runs even after another fails.
    func killBlockingStates() async -> [any Error] {
        var errors: [any Error] = []
        do { try await killSplitIPv4States(on: splitIPv4StateInterfaces) }
        catch { errors.append(error) }
        do { try await killWithdrawnIPv6States(recording: nil) }
        catch { errors.append(error) }
        do { try await killWithdrawnDNSStates(recording: []) }
        catch { errors.append(error) }
        // The blocking text allows no stateful pass: what the rules before it allowed is flushed (bound) and killed (floating).
        if sourceKillPending {
            do {
                try await runner.killStates(.interface(context.underlay))
                try await killIPv6States(runner: runner, modifiers: modifiers, primary: context.underlay)
                // The flush is done for these interfaces: the next entry into blocking need not repeat it.
                blockingInterfaces = Set([context.underlay] + [modifiers.ipv6Underlay].compactMap(\.self))
                blockingUnderlayIdentity = underlayIdentity; pendingFlushDone = true
                try await killPendingSourceStates()
            } catch { errors.append(error) }
        }
        return errors
    }

    /// The physical resolver passes' states (dnsfree review High 1): pf keeps them floating, so neither the replacement
    /// rules nor an interface flush end them. Records the resolvers the committed text passes, then kills every withdrawn
    /// resolver's states on all interfaces, retried at once; a kill that keeps failing stays pending, fails the apply and
    /// is retried by the fail-closed blocking load.
    func killWithdrawnDNSStates(recording resolvers: [PFResolver]) async throws {
        dnsStates.record(resolvers)
        guard !dnsStates.pending.isEmpty else { return }
        var failure: any Error?
        for _ in 0 ..< Self.stateKillAttempts {
            do { try await runner.killStates(.destinations(Array(Set(dnsStates.pending.map(\.address))))); failure = nil; break }
            catch { failure = error }
        }
        if let failure {
            throw failure
        }
        dnsStates.markClean()
        // A failed shrink only leaves extra resolvers for a restart to kill.
        try? persistDNSRecovery()
    }

    /// Keeps the journal's resolver record equal to the ledger. Growth must be durable before the commit that may install
    /// the exception, so a failed write fails the load before it.
    func persistDNSRecovery() throws {
        let destinations = dnsStates.journalled.map(\.text)
        guard destinations != journalledDNS else { return }
        try journal.writeDNSRecovery(destinations: destinations)
        journalledDNS = destinations
    }

    /// State lifecycle rule (M08-T15 section 2): after a load that changed the nat section, including to empty, kill
    /// every state sourced from the previous section's tunnel addresses. Only NAT states have a tunnel address as their
    /// source. A failed kill stays pending for the next load.
    func killReplacedNATStates(_ text: String, sources: [PFAddress]) async throws {
        nat.record(text, sources: sources, address: natAddress)
        try await killPendingNATStates()
    }

    func killPendingNATStates() async throws {
        if let failure = await cleanNATStates().first {
            throw failure
        }
    }

    /// State clean-up (M08-T18 R1 to R4): `-k` per pending source, retried at once. If it keeps failing, the states of
    /// every interface a nat section used are flushed, each one tried even after another fails. A state read must then
    /// name no pending source in a NAT state; it also follows a successful `-k` whenever the anchor's verified nat
    /// section is empty, since no new NAT state can appear then. Every flush or read error is returned; any error keeps
    /// the sources pending, and the caller reports failed. The `-k` errors are not returned once the flush replaced it.
    func cleanNATStates() async -> [any Error] {
        guard !nat.pending.isEmpty else { return [] }
        var killed = false
        for _ in 0 ..< Self.stateKillAttempts where !killed {
            killed = await (try? runner.killStates(.sources(Array(nat.pending)))) != nil
        }
        var errors: [any Error] = []
        let interfaces = nat.interfaces.isEmpty ? [context.underlay] : nat.interfaces.sorted { $0.name < $1.name }
        for interface in interfaces where !killed {
            do { try await runner.killStates(.interface(interface)) }
            catch { errors.append(error) }
        }
        if !killed || nat.section.isEmpty {
            do {
                if try await !runner.natStates(naming: nat.pending, on: interfaces).isEmpty {
                    errors.append(DaemonFailure.pfVerification)
                }
            } catch { errors.append(error) }
        }
        if errors.isEmpty {
            nat.markClean()
            // A failed shrink only leaves extra addresses for a restart to kill.
            try? persistNATRecovery()
        }
        return errors
    }

    /// Keeps the journal's recovery record equal to the ledger (M08-T19). Growth must be durable before the commit that
    /// may install the sources, so a failed write fails the load before it. From a stop's `.disconnecting` or a pending
    /// disconnect on, the record keeps every source and interface it held until the empty load is verified (R1).
    func persistNATRecovery() throws {
        var sources = nat.journalled.map(\.text), interfaces = nat.interfaces.map(\.name).sorted()
        if emptyPending || retainingNAT {
            sources = Array(Set(sources).union(journalledNAT)).sorted()
            interfaces = Array(Set(interfaces).union(journalledInterfaces)).sorted()
        }
        guard sources != journalledNAT || interfaces != journalledInterfaces || emptyPending != journalledEmptyPending else { return }
        try journal.writeNATRecovery(sources: sources, interfaces: interfaces, emptyPending: emptyPending)
        journalledNAT = sources; journalledInterfaces = interfaces; journalledEmptyPending = emptyPending
    }

    /// The IPv6 translation is inert unless the seam enables it (M08-T20, DEC-189): its replies would reach the stack
    /// through lo0 addressed to the utun address, which XNU's default hybrid interface check drops
    /// (bsd/netinet6/ip6_input.c, xnu-12377.1.9, lines 644-654), so listed IPv6 traffic stays in the tunnel. Records
    /// whether listed ports keep their IPv6 traffic in the tunnel: the tunnel has an IPv6 source on an IPv6 underlay and
    /// no IPv6 translation runs, because the seam is off or macOS gave no usable NAT66 target (it may omit the address
    /// flags, M08-T19d), so the status names them either way.
    func gatedIPv6PortNAT(_ profile: TunnelProfile?, _ modifiers: PolicyModifiers) -> PFPortNAT? {
        let underlay = modifiers.underlay
        let translation = ipv6PortTranslation ? PFPortNAT.ipv6(profile, underlay: underlay) : nil
        ipv6PortTranslationHeldBack = translation == nil && !modifiers.exclusionPorts.isEmpty
            && underlay.ipv6DefaultRouteAvailable && underlay.interfaceV6Name != nil && !PFPortNAT.ipv6Sources(profile).isEmpty
        return translation
    }

    /// The modifiers the enforcer keeps: the IPv6 translation only with the seam on (M08-T19d), so a caller that supplies
    /// `PFModifiers.portNAT6` directly (the initialiser, `configure(context:modifiers:)`) cannot bypass the switch.
    static func gatedModifiers(_ modifiers: PFModifiers, translating ipv6: Bool) -> PFModifiers {
        guard !ipv6, modifiers.portNAT6 != nil else { return modifiers }
        return PFModifiers(
            allowLAN: modifiers.allowLAN, captiveWindow: modifiers.captiveWindow, ipv6Policy: modifiers.ipv6Policy,
            appleServices: modifiers.appleServices, ipv6Underlay: modifiers.ipv6Underlay, canary: modifiers.canary,
            exclusions: modifiers.exclusions, exclusionPorts: modifiers.exclusionPorts, portNAT: modifiers.portNAT,
            allowOutsideIPv4: modifiers.allowOutsideIPv4, killSwitch: modifiers.killSwitch,
            routesUnmanaged: modifiers.routesUnmanaged, lockdown: modifiers.lockdown, unroutedRanges: modifiers.unroutedRanges,
        )
    }
}

public extension PolicyEnforcer {
    /// A lockdown stop kept the record past its blocking load (M08-T19c); once the controller has removed DNS and the
    /// stop has finished under the verified lockdown text with clean states, the record shrinks to the ledger. Anything
    /// else (a pending disconnect, states still pending, another policy) keeps it. A failed write keeps it too (M08-T19d):
    /// the record is still retained, so the stop's retry shrinks it again. A disconnect whose post-release shrink failed
    /// (the empty anchor verified, the reference released, the record still journalled) shrinks it here as well, and a
    /// failed write throws, so the controller keeps its teardown mark until the record is gone (M08-T19d).
    func finishTeardown() async throws {
        try await slot.acquire(); defer { slot.release() }
        if !retainingNAT, !emptyPending, loadedPolicy == .disconnected, verificationStatus == .unprotected, nat.pending.isEmpty {
            try persistNATRecovery()
            return
        }
        // A doubt (another program's earlier rule, a filter that does not evaluate the text) leaves the lockdown text unmeasured
        // for good: the states are clean and the text is loaded, so it never holds the teardown.
        let settled = verificationStatus == .blocked || (verificationStatus == .unknown && (earlierPassSeen || evaluationLostSeen))
        guard retainingNAT, !emptyPending, loadedPolicy == .lockdown, settled, nat.pending.isEmpty else { return }
        retainingNAT = false
        do { try persistNATRecovery() } catch {
            retainingNAT = true
            throw error
        }
    }

    /// Listed ports whose IPv6 traffic would be translated, but IPv6 port exclusion is not supported yet: it stays in
    /// the tunnel (M08-T20, DEC-189).
    func ipv6PortTranslationHeld() async -> Bool {
        ipv6PortTranslationHeldBack
    }
}
