// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXPolicy

/// The step checkpoint and the journal entries it writes: moved out of the controller body unchanged.
package extension TunnelController {
    func checkpoint(_ step: DaemonStep, generation: Generation) async throws {
        try check(generation)
        try await steps.before(step, generation: generation)
        try check(generation)
        noteStepBegin(step)
        try entry(step, .willApply, generation: generation)
        if [.createEngine, .configureEngine, .engineUp, .configureInterface, .installRoutes, .installDNS].contains(step) {
            var resources = resource(generation); resources.attemptedSteps.insert(step)
            try updateResource(resources, generation: generation)
        }
    }

    /// One fixed-vocabulary line per step: its name and the milliseconds since the current operation began.
    func noteStepBegin(_ step: DaemonStep) {
        lastStep = step
        let elapsed = operationStartedAt.map { operationClock.now - $0 } ?? .zero
        let milliseconds = elapsed.components.seconds * 1000 + elapsed.components.attoseconds / 1_000_000_000_000_000
        operationLog("step \(step.rawValue) begin +\(max(0, milliseconds))")
    }

    func entry(_ step: DaemonStep, _ action: DaemonJournalEntry.Action, generation: Generation, recovery: Bool = false) throws {
        try journal.mutate(generation: recovery ? nil : generation) {
            $0.entries.append(DaemonJournalEntry(generation: generation, step: step, action: action))
        }
    }

    func resource(_ generation: Generation) -> GenerationResources {
        journal.snapshot().resources.first { $0.generation == generation } ?? GenerationResources(generation: generation)
    }

    func updateResource(_ value: GenerationResources, generation: Generation) throws {
        try journal.mutate(generation: generation) { document in
            var merged = value
            if let existing = document.resources.first(where: { $0.generation == value.generation }) {
                merged.attemptedSteps.formUnion(existing.attemptedSteps)
            }
            document.resources.removeAll { $0.generation == value.generation }; document.resources.append(merged)
        }
    }
}
