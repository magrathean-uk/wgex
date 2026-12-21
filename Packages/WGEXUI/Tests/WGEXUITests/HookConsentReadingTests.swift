// SPDX-License-Identifier: MIT
#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// A daemon that cannot answer is not a daemon that says "off": the editor must show an unknown state.
    @MainActor
    private struct HookConsentReadingTests {
        private func shell(read: @escaping (UUID) async throws -> String?) -> MacShellModel {
            MacShellModel(
                dependencies: .init(
                    backend: FakeTunnelBackend(), service: FakeServiceController(initial: .enabled), simulated: true,
                    operations: MacShellOperations().adding(hooks: MacHookOperations(read: read)),
                ),
                profiles: [],
            )
        }

        @Test func `a failed consent read is unknown, an answer is known`() async {
            struct Unreachable: Error {}
            #expect(await shell(read: { _ in throw Unreachable() }).hooksConsent(UUID()) == .unknown)
            #expect(await shell(read: { _ in nil }).hooksConsent(UUID()) == .known(nil))
            #expect(await shell(read: { _ in "abc" }).hooksConsent(UUID()) == .known("abc"))
        }
    }
#endif
