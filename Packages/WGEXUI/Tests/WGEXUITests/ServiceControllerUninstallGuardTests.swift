// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS)
    import Foundation
    import Synchronization
    import Testing
    import WGEXCore
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    @testable import WGEXUI

    /// The guard in `ServiceController` stays in front of every `SMAppService` call, the uninstall's included.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct ServiceControllerUninstallGuardTests {
        @Test
        func `the host guard runs before every ServiceController system operation`() async {
            let log = UninstallLog()
            let stub = ServiceStub("service", log: log)
            let controller = stub.controller(guarded: true)
            await #expect(throws: ServiceError.hostGuard) { try await controller.unregisterIfRegistered() }
            await #expect(throws: ServiceError.hostGuard) { try await controller.unregister() }
            await #expect(throws: ServiceError.hostGuard) { try await controller.register() }
            await #expect(throws: ServiceError.hostGuard) { try await controller.setLoginItemEnabled(false) }
            await #expect(throws: ServiceError.hostGuard) { try await controller.setLoginItemEnabled(true) }
            controller.openApproval()
            controller.refresh()
            var states = controller.state.makeAsyncIterator()
            #expect(await states.next() == .notRegistered)
            #expect(log.all.isEmpty)
        }

        @Test
        func `inside a VM unregisterIfRegistered reads the state and unregisters only a registered service`() async throws {
            let log = UninstallLog()
            let registered = ServiceStub("on", log: log).controller()
            try await registered.unregisterIfRegistered()
            try await registered.unregisterIfRegistered()
            #expect(log.all.filter { !$0.hasSuffix(".status") } == ["on.unregister"])
            let pending = ServiceStub("approval", log: log, state: .requiresApproval).controller()
            try await pending.unregisterIfRegistered()
            #expect(log.count("approval.unregister") == 1)
            #expect(log.all.allSatisfy { !$0.hasSuffix(".register") })
        }
    }
#endif
