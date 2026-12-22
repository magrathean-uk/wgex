// SPDX-License-Identifier: MIT

#if WGEX_LAB_BUILD
    import Foundation
    import Synchronization
    import Testing
    @testable import WGEXDaemonCore
    import WGEXDaemonProtocol

    /// The daemon decides for itself whether a lab grant token is real; it never takes the app's word.
    private struct LabAdminAuthorisationTests {
        private struct FixedSysctl: SysctlReading {
            let value: Int64?
            func integer(named name: String) -> Int64? { name == HypervisorPresence.sysctlName ? value : nil }
        }

        /// One file system seen by both the marker check of `LabGuard` and the grant's own check.
        private struct Files {
            var marker = true
            var fixture = true
            func exists(_ path: String) -> Bool {
                path == LabGuard.markerPath ? marker : path == LabAdminGrant.fixturePath ? fixture : false
            }
        }

        private struct MarkerView: LabMarkerInspecting {
            let files: Files
            func status(atPath path: String) -> LabMarkerStatus? {
                files.exists(path) ? LabMarkerStatus(isRegularFile: true, ownerUID: 0, permissions: 0o644) : nil
            }

            func contents(atPath _: String, limit _: Int) -> Data? { nil }
        }

        private struct FixtureView: LabFixtureInspecting {
            let files: Files
            func status(atPath path: String) -> LabFixtureStatus? {
                files.exists(path) ? LabFixtureStatus(isRegularFile: true, ownerUID: 0, ownerGID: 0, permissions: 0o644) : nil
            }
        }

        private final class Calls: Sendable {
            let baseChecks = Mutex<[Data?]>([])
            let recorded = Mutex(0)
        }

        private func decide(
            _ token: Data? = LabAdminGrant.token, compiled: Bool = true, hypervisor: Int64 = 1, files: Files = Files(),
            consoleUser: Bool = true, uid: uid_t = 501, calls: Calls = Calls(),
        ) async -> Bool {
            let base = DaemonAuthorisation(isConsoleUser: { _ in consoleUser }, hasAdminRight: { bytes, _ in
                calls.baseChecks.withLock { $0.append(bytes) }
                return false
            })
            let authorisation = base.addingLabFixtureAdmin(
                labGuard: LabGuard(compiledForLab: compiled, sysctl: FixedSysctl(value: hypervisor), marker: MarkerView(files: files)),
                grant: LabAdminGrant(compiledForLab: compiled, sysctl: FixedSysctl(value: hypervisor), files: FixtureView(files: files)),
                record: { calls.recorded.withLock { $0 += 1 } },
            )
            let peer = VerifiedPeerIdentity(uid: uid, pid: 7, auditSessionID: 10, codeSigningVerdict: .requirementSatisfied)
            return await authorisation.hasAdminRight(token, peer)
        }

        @Test func `the full guard and the fixture grant the step and record it once`() async {
            let calls = Calls()
            #expect(await decide(calls: calls))
            #expect(calls.recorded.withLock { $0 } == 1)
            #expect(calls.baseChecks.withLock { $0.isEmpty })
        }

        @Test func `each of the four conditions missing leaves the real path, with nothing recorded`() async {
            let cases: [(String, Bool, Int64, Files)] = [
                ("not compiled for lab", false, 1, Files()), ("no hypervisor", true, 0, Files()),
                ("no lab marker", true, 1, Files(marker: false)), ("no grant fixture", true, 1, Files(fixture: false)),
            ]
            for (name, compiled, hypervisor, files) in cases {
                let calls = Calls()
                #expect(await !decide(compiled: compiled, hypervisor: hypervisor, files: files, calls: calls), "\(name)")
                #expect(calls.recorded.withLock { $0 } == 0, "\(name)")
                #expect(calls.baseChecks.withLock { $0 } == [LabAdminGrant.token], "\(name)")
            }
        }

        @Test func `a peer that is neither root nor the console user gets no fixture grant`() async {
            let calls = Calls()
            #expect(await !decide(consoleUser: false, calls: calls))
            #expect(calls.recorded.withLock { $0 } == 0)
            #expect(await decide(consoleUser: false, uid: 0))
        }

        @Test func `a real external form or no form never reaches the fixture`() async {
            for bytes in [Data(count: 32), Data?.none] {
                let calls = Calls()
                #expect(await !decide(bytes, calls: calls))
                #expect(calls.recorded.withLock { $0 } == 0)
                #expect(calls.baseChecks.withLock { $0 } == [bytes])
            }
        }
    }
#endif
