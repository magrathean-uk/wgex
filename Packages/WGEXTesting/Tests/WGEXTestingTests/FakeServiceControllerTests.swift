// SPDX-License-Identifier: MIT

import Testing
import WGEXCore
import WGEXTesting

private struct FakeServiceControllerTests {
    @Test
    func `register moves to approval and observers see it`() async throws {
        let controller = FakeServiceController()
        var states = controller.state.makeAsyncIterator()
        #expect(await states.next() == .notRegistered)
        try await controller.register()
        #expect(await states.next() == .requiresApproval)
        controller.transition(to: .enabled)
        #expect(await states.next() == .enabled)
        controller.openApproval()
        #expect(controller.calls == [.register, .openApproval])
    }

    @Test
    func `register can fail through a fault`() async {
        let controller = FakeServiceController()
        controller.faults.arm("register", error: ServiceError.hostGuard)
        await #expect(throws: ServiceError.hostGuard) { try await controller.register() }
    }

    @Test
    func `racing transitions reach a reader in the order they were stored`() async {
        for _ in 0 ..< 200 {
            let controller = FakeServiceController()
            var states = controller.state.makeAsyncIterator()
            await withTaskGroup(of: Void.self) { group in
                group.addTask { controller.transition(to: .enabled) }
                group.addTask { controller.transition(to: .requiresApproval) }
            }
            var last: ServiceState?
            for _ in 0 ..< 3 {
                last = await states.next()
            }
            var current = controller.state.makeAsyncIterator()
            #expect(await current.next() == last)
        }
    }

    @Test
    func `a reader is counted until it ends`() async {
        let controller = FakeServiceController()
        #expect(controller.subscriberCount == 0)
        let reader = Task { for await _ in controller.state {} }
        while controller.subscriberCount == 0 { await Task.yield() }
        reader.cancel()
        await reader.value
        #expect(controller.subscriberCount == 0)
    }
}
