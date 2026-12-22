// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    import WGEXUI

    /// More Time on the open sign-in window: offered once, from the service's status alone, with the existing copy on refusal.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacSignInExtensionTests {
        private let date = Date(timeIntervalSince1970: 1_800_000_000)
        private let generation = Generation(rawValue: 1)

        /// A window with `remaining` seconds left; `extended` is what the service reports (nil: it does not say).
        private func status(extended: Bool?, remaining: TimeInterval = 90) -> TunnelStatus {
            let expires = date.addingTimeInterval(remaining)
            var status = TunnelStatus(
                phase: .captiveWindow(generation, expires: expires), protection: .captiveWindow(expires: expires),
                transport: nil, health: .idle, recentEvents: [],
            )
            status.captiveWindowExtended = extended
            status.measuredAt = date
            return status
        }

        private func shell(_ status: TunnelStatus, operations: MacShellOperations = MacShellOperations()) -> MacShellModel {
            let profile = TunnelProfile(name: "Home")
            var status = status
            status.activeProfileID = profile.id
            let model = MacShellModel(
                dependencies: .init(
                    backend: FakeTunnelBackend(), service: FakeServiceController(initial: .enabled), simulated: true,
                    operations: operations,
                ),
                profiles: [profile], status: status, now: date,
            )
            model.receiveService(.enabled)
            return model
        }

        private func extra(_ model: MacShellModel) -> MacTunnelPagePresentation.Extra? {
            MacTunnelPagePresentation(model: model, profile: model.profiles[0]).status.extra
        }

        private func menu(_ model: MacShellModel) -> [MacMenuPresentation.Row] {
            MacMenuPresentation(model: model).rows
        }

        @Test func `an open window offers More Time next to End, in the page and the menu`() async throws {
            var asked: [Int] = []
            let model = shell(status(extended: false), operations: MacShellOperations(extendCaptiveWindow: { asked.append($0) }))
            #expect(extra(model) == .signInOpen(.offered))
            let more = try #require(menu(model).first { $0.command == .extendSignIn })
            #expect(more.title == "More Time")
            #expect(more.enabled)
            #expect(menu(model).contains { $0.command == .endSignIn })
            await model.extendCaptiveWindow()
            // The length is the sign-in window's own; the service clamps it.
            #expect(asked == [model.preferences.global.captiveWindowSeconds])
        }

        @Test func `the real page says the traffic is unprotected with the countdown while the window is open`() {
            let model = shell(status(extended: false, remaining: 90))
            let page = MacTunnelPagePresentation(model: model, profile: model.profiles[0]).status
            #expect(page.warning == "Your traffic is not protected until the window ends. Use it only to sign in.")
            #expect(page.detail?.contains("1:30") == true)
            #expect(page.extra == .signInOpen(.offered))
            // Only while a window is open.
            var closed = status(extended: false)
            closed.phase = .active(generation); closed.protection = .protected
            let other = shell(closed)
            #expect(MacTunnelPagePresentation(model: other, profile: other.profiles[0]).status.warning == nil)
        }

        @Test func `after the extension the control is gone and a short line says it was used`() async throws {
            var asked = 0
            let model = shell(status(extended: true), operations: MacShellOperations(extendCaptiveWindow: { _ in asked += 1 }))
            #expect(extra(model) == .signInOpen(.used))
            #expect(!menu(model).contains { $0.command == .extendSignIn })
            let note = try #require(menu(model).first { $0.id == "extendedNote" })
            #expect(note.title == "This window was extended once." && note.command == nil)
            await model.extendCaptiveWindow()
            #expect(asked == 0)
        }

        @Test func `a service that does not say gets no control and no claim`() async {
            var asked = 0
            let model = shell(status(extended: nil), operations: MacShellOperations(extendCaptiveWindow: { _ in asked += 1 }))
            #expect(extra(model) == .signInOpen(nil))
            #expect(!menu(model).contains { $0.command == .extendSignIn || $0.id == "extendedNote" })
            await model.extendCaptiveWindow()
            #expect(asked == 0)
        }

        @Test func `a refusal shows the existing copy, never a raw error, and the window stays as the service reports it`() async {
            let refusal = TunnelError.backendUnavailable
            let model = shell(status(extended: false), operations: MacShellOperations(extendCaptiveWindow: { _ in throw refusal }))
            await model.extendCaptiveWindow()
            #expect(model.operationMessage == MacErrorCopy(error: refusal).message)
            #expect(model.operationMessage?.contains("backendUnavailable") == false)
            #expect(extra(model) == .signInOpen(.offered))
        }

        @Test func `a closed window offers nothing and sends nothing`() async {
            var asked = 0
            var blocked = status(extended: nil)
            blocked.phase = .failed(.timedOut, blockedByPolicy: true, needsSecrets: false)
            blocked.protection = .blocked
            let model = shell(blocked, operations: MacShellOperations(extendCaptiveWindow: { _ in asked += 1 }))
            #expect(!menu(model).contains { $0.command == .extendSignIn || $0.id == "extendedNote" })
            await model.extendCaptiveWindow()
            #expect(asked == 0)
        }
    }
#endif
