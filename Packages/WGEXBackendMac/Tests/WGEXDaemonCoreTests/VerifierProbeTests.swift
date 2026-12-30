// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore

@Suite(.timeLimit(.minutes(1)))
private struct VerifierProbeTests {
    @Test
    func `probe idle underlay change reaches the controller`() async throws {
        let harness = try ControllerHarness()
        try await harness.install()
        #expect(harness.journal.snapshot().pfPolicy == .disconnected)
        let moved = UnderlaySnapshot(v4: 8, v6: nil, resolvers: ["198.51.100.53"], interfaceNames: ["moved0"])
        try await harness.controller.networkChanged(trigger: .configuration, underlay: .init(snapshot: moved, satisfied: true))
        let seen = await harness.controller.underlay
        #expect(seen == moved, "controller underlay after idle change: \(seen.interfaceNames) \(seen.resolvers)")
    }

    @Test
    func `probe persistent restart failures saturate at sixty seconds`() async throws {
        let harness = try ControllerHarness()
        try await harness.install()
        harness.trace.fail(at: "engine.up")
        await #expect(throws: (any Error).self) { _ = try await harness.start() }
        var generations: [UInt64] = await [harness.controller.currentGeneration.rawValue]
        var elapsed = 0
        var restartsAt: [Int] = []
        for _ in 0 ..< 200 {
            harness.clock.advance(.seconds(1)); elapsed += 1
            harness.trace.fail(at: "engine.up")
            try? await harness.controller.tick()
            let now = await harness.controller.currentGeneration.rawValue
            if now != generations.last {
                restartsAt.append(elapsed); generations.append(now)
            }
        }
        // 5, 15, then 60 s apart for as long as it keeps failing.
        #expect(restartsAt == [5, 20, 80, 140, 200], "restarts at: \(restartsAt)")
    }

    @Test
    func `probe fail after active cycles on the five second step`() async throws {
        let harness = try ControllerHarness()
        try await harness.install(); let epoch = try await harness.start()
        await harness.handshake(epoch)
        var generation = epoch
        // Every change between active and not, from the answered start on.
        var changes = [true]
        for _ in 0 ..< 120 {
            harness.clock.advance(.seconds(1))
            if case .active = await harness.controller.status.phase {
                harness.trace.fail(at: "verify")
            }
            try? await harness.controller.tick()
            let current = await harness.controller.currentGeneration
            if current != generation {
                generation = current
                await harness.handshake(current)
            }
            let active = if case .active = await harness.controller.status.phase { true } else { false }
            if active != changes.last {
                changes.append(active)
            }
        }
        #expect(changes.starts(with: [true, false, true, false, true]), "fails, recovers, fails and recovers: \(changes)")
        let calls = harness.trace.calls.filter { $0 == "verify" }.count
        #expect(calls < 10, "verify calls in 120 s while flapping: \(calls); changes: \(changes)")
    }

    @Test
    func `probe one transient journal write error leaves the next mutation to commit`() throws {
        let harness = try ControllerHarness(), fail = Mutex(false)
        let directory = try StateDirectory(root: harness.root, observingWrites: { _ in
            if fail.withLock({ $0 }) {
                throw HostTestError.injected
            }
        })
        let journal = try DaemonJournal(directory: directory)
        let generation = try journal.allocate(intent: nil)
        let before = journal.snapshot().pfPolicy
        fail.withLock { $0 = true }
        #expect(throws: HostTestError.self) { try journal.mutate(generation: generation) { $0.pfPolicy = .lockdown } }
        #expect(journal.snapshot().pfPolicy == before)
        fail.withLock { $0 = false }
        try journal.mutate(generation: generation) { $0.pfPolicy = .error }
        #expect(journal.snapshot().pfPolicy == .error)
        #expect(try DaemonJournal(directory: StateDirectory(root: harness.root)).snapshot().pfPolicy == .error)
    }
}
