// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// Keeps the tunnel's lines as the daemon's rings do: none is taken once the tunnel's log is retired.
private final class RetiringLog: DaemonDiagnosticsProviding {
    private let state = Mutex<(lines: [String], retired: Set<UUID>)>(([], []))
    var lines: [String] {
        state.withLock { $0.lines }
    }

    func recordEngine(_ message: String, date _: Date, profileID: UUID?) {
        state.withLock { state in
            if let profileID, state.retired.contains(profileID) { return }
            state.lines.append(message)
        }
    }

    func retire(_ profileID: UUID) {
        state.withLock { _ = $0.retired.insert(profileID) }
    }

    func logs(since _: Date?, limit _: Int, visibleProfileIDs _: Set<UUID>) async throws -> [RedactedLogLine] { [] }
    func bundle(_: DiagnosticsRequest, visibleProfileIDs _: Set<UUID>) async throws -> DiagnosticsBundle {
        throw DaemonFailure.integrationNotImplemented("diagnostics")
    }
}

/// A consent store that cannot remove its records.
private final class StuckConsentStore: HookConsentStoring {
    private let base = InMemoryHookConsentStore()
    func load(_ profileID: UUID) throws -> HookConsentRecord? { try base.load(profileID) }
    func save(_ record: HookConsentRecord) throws { try base.save(record) }
    func remove(_: UUID) throws { throw HostTestError.injected }
    func removeAll() throws { try base.removeAll() }
}

@Suite(.timeLimit(.minutes(1)))
private struct RemovedTunnelLogTests {
    @Test
    func `a hook approval that cannot be removed is said in the tunnel's log`() async throws {
        let log = RetiringLog()
        let harness = try ControllerHarness(diagnostics: log, hooks: { _ in HookService(store: StuckConsentStore()) })
        try await harness.install()
        let id = harness.profile.id
        let context = DaemonRequestContext(
            peer: VerifiedPeerIdentity(uid: ControllerHarness.uid, pid: 7, auditSessionID: 10, codeSigningVerdict: .requirementSatisfied),
            visibleProfileIDs: [id], clientBuild: 1,
        )
        #expect(await harness.controller.handle(.removeProfile(id, purgeSecrets: false), context: context, secrets: nil) == .ok)
        #expect(log.lines.contains("hooks consent record could not be removed after the tunnel was removed"))
    }
}
