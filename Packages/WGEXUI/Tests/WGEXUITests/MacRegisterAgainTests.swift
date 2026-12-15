// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    import WGEXUI

    /// M04-T38 (REV-M04-T37b): Register Again never unregisters on the strength of a status read taken after a granted
    /// lease lapsed, nor of an End Trial that did not end the trial. WGEX cannot tell then whether a trial is armed, so the
    /// user is asked explicitly, Cancel being the default; unset (previews, tests), the warning is shown.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacRegisterAgainTests {
        private let date = Date(timeIntervalSince1970: 1_800_000_000)

        private func status() -> TunnelStatus {
            var status = TunnelStatus(
                phase: .active(Generation(rawValue: 1)), protection: .protected, transport: nil, health: .idle, recentEvents: [],
            )
            status.measuredAt = date
            return status
        }

        private func model(_ service: FakeServiceController, answer: Bool?, asked: @escaping @MainActor () -> Void) -> MacShellModel {
            let model = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: service, simulated: true),
                profiles: [TunnelProfile(name: "Home")], status: status(), now: date,
            )
            if let answer {
                model.confirmRegisterAgainUnreached = { asked(); return answer }
            }
            return model
        }

        /// A granted lease is no longer held, and asking for it again fails. A status read (here one showing no trial) never
        /// decides then, since a trial armed after it would pass unseen.
        @Test(arguments: [nil, false, true] as [Bool?])
        func `register again asks explicitly when the lease cannot be asked for again`(_ answer: Bool?) async {
            let service = FakeServiceController(initial: .enabled)
            var asked = 0
            let model = model(service, answer: answer) { asked += 1 }
            var leases = 0
            model.daemonHooks.quiesceForUnregister = {
                leases += 1
                if leases > 1 {
                    throw TunnelError.backendUnavailable
                }
            }
            model.daemonHooks.unregisterLeaseHeld = { false }
            var reads = 0
            let fresh = status()
            model.daemonHooks.currentStatus = { reads += 1; return fresh }
            model.daemonHooks.endTrial = { _ in Issue.record("a trial was ended") }
            await model.reregisterService()
            #expect(leases == 2)
            #expect(reads == 0)
            #expect(asked == (answer == nil ? 0 : 1))
            #expect(service.calls.contains(.unregister) == (answer == true))
            #expect(model.operationMessage == (answer == nil ? MacStrings.registerAgainUnreachedWarning : nil))
        }

        /// Without the lease, a fresh read shows trial A and the user chose End Trial, but the named abort failed (the CLI may
        /// have replaced A meanwhile): Register Again never proceeds on the strength of it.
        @Test(arguments: [nil, false, true] as [Bool?])
        func `register again asks explicitly when end trial did not end the trial`(_ answer: Bool?) async {
            let deadline = date.addingTimeInterval(600)
            let service = FakeServiceController(initial: .enabled)
            var asked = 0
            let model = model(service, answer: answer) { asked += 1 }
            model.daemonHooks.quiesceForUnregister = { throw TunnelError.backendUnavailable }
            let trial = UUID()
            var armed = status()
            armed.cutover = .armed(deadline: deadline)
            armed.cutoverTrialID = trial
            model.daemonHooks.currentStatus = { armed }
            var ended: [UUID] = []
            model.daemonHooks.endTrial = { ended.append($0); throw TunnelError.backendUnavailable }
            model.confirmEndingTrial = { _ in true }
            await model.reregisterService()
            #expect(ended == [trial])
            #expect(asked == (answer == nil ? 0 : 1))
            #expect(service.calls.contains(.unregister) == (answer == true))
            #expect(model.operationMessage == (answer == nil ? MacStrings.registerAgainUnreachedWarning : nil))
        }
    }
#endif
