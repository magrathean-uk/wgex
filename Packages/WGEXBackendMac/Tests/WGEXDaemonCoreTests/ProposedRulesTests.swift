// SPDX-License-Identifier: MIT
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// The values prepared once per proposed text are those the text itself gives, and only an accepted load publishes them.
private struct ProposedRulesTests {
    private func make(
        _ system: PFScriptedSystem, canaryProbe: (@Sendable () async throws -> Void)? = nil,
    ) throws -> PolicyEnforcer {
        try PolicyEnforcer(
            runner: PFCtl(system: system), journal: PFMemoryJournal(),
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501), canaryProbe: canaryProbe,
        )
    }

    @Test
    func `prepared values match the normalised text`() throws {
        let context = try PFContext(underlay: PFInterface("en0"), consoleUID: 501)
        let texts = try [
            "",
            PacketFilterRenderer.render(phase: .error, modifiers: PFModifiers(), context: context),
            PacketFilterRenderer.render(phase: .connecting, modifiers: PFModifiers(captiveWindow: true), context: context),
        ]
        for text in texts {
            let rules = PFProposedRules(text)
            #expect(rules.text == text)
            #expect(rules.filter == PacketFilterReadback.canonicalFilter(text))
            #expect(rules.statefulPasses == PolicyEnforcer.statefulPasses(text))
        }
    }

    @Test
    func `changed and unchanged loads publish the filter of the text in the anchor`() async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal())
        // Only an enforcer with a canary probe keeps a text that is already loaded.
        let enforcer = try make(system, canaryProbe: { await system.probe() })
        for policy in [PacketFilterPolicy.error, .lockdown] {
            try await enforcer.apply(policy)
            let loaded = await system.loaded
            #expect(await enforcer.loadedCanonical == PacketFilterReadback.canonicalFilter(loaded))
        }
        let accepted = await enforcer.loadedCanonical
        let loads = await system.calls.count { $0.contains("-f") }
        try await enforcer.apply(.lockdown)
        #expect(await system.calls.count { $0.contains("-f") } == loads)
        #expect(await enforcer.loadedCanonical == accepted)
    }

    @Test
    func `failed and empty loads publish the same filter as before`() async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(system)
        try await enforcer.apply(.lockdown)
        let accepted = await enforcer.loadedCanonical
        await system.setMismatch()
        await #expect(throws: DaemonFailure.self) { try await enforcer.apply(.error) }
        #expect(await enforcer.loadedCanonical == accepted)

        let empty = try make(PFScriptedSystem(journal: PFMemoryJournal()))
        try await empty.apply(.disconnected)
        #expect(await empty.loadedCanonical.isEmpty)
    }
}
