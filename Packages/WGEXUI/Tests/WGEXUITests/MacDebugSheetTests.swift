// SPDX-License-Identifier: MIT

#if os(macOS) && DEBUG
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// The debug sheet builds a simulated app of its own each time it opens. What it starts must end when it closes, or every
    /// visit leaves a shell and its streams behind until the app quits.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacDebugSheetTests {
        /// Holds a preference read until the test lets it go.
        private final class Gate {
            private(set) var entered = false
            private var waiting: CheckedContinuation<Void, Never>?

            func pass() async {
                entered = true
                await withCheckedContinuation { waiting = $0 }
            }

            func open() {
                waiting?.resume(); waiting = nil
            }
        }

        /// One visit: the model the sheet owns, over fakes that count who is still reading them.
        private struct Visit {
            let tunnel = FakeTunnelBackend()
            let service = FakeServiceController(initial: .enabled)
            let app: MacAppModel

            @MainActor init(root: URL, gate: Gate? = nil) {
                let persistence = MacPersistence(container: root, simulated: true)
                let secrets = InMemorySecretStore()
                let shell = MacShellModel(
                    dependencies: MacShellDependencies(backend: tunnel, service: service, simulated: true),
                    profiles: [TunnelProfile(name: "Example")],
                )
                app = MacAppModel(composition: MacAppComposition(
                    persistence: persistence, secretStore: secrets, daemon: nil, shell: shell,
                    repository: MacProfileRepository(container: root, store: persistence.store, secrets: secrets),
                ), preferencesLoader: {
                    await gate?.pass()
                    return MacPreferences()
                }, applyDockPolicy: { _ in })
            }
        }

        private func until(_ what: Comment, _ condition: () -> Bool) async throws {
            for _ in 0 ..< 2000 where !condition() {
                try await Task.sleep(for: .milliseconds(5))
            }
            #expect(condition(), what)
        }

        @Test func `each visit reads its fakes once and leaves no reader and no shell behind`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            for _ in 0 ..< 3 {
                weak var shell: MacShellModel?
                let tunnel: FakeTunnelBackend, service: FakeServiceController
                do {
                    let visit = Visit(root: root)
                    (tunnel, service, shell) = (visit.tunnel, visit.service, visit.app.shell)
                    await visit.app.start()
                    // A look at the service while it is not known yet reads its stream for a moment, too, so a count of one
                    // alone can be that look, before the observer subscribes or before the look begins. Once the shell
                    // knows the service is enabled no further look starts, and the reader left is the observer.
                    try await until("each stream is read once") {
                        visit.app.shell.serviceState == .enabled && tunnel.subscriberCount == 1 && service.subscriberCount == 1
                    }
                    try await Task.sleep(for: .milliseconds(50))
                    #expect(tunnel.subscriberCount == 1 && service.subscriberCount == 1)
                    visit.app.stopObserving()
                }
                try await until("the readers have ended") { tunnel.subscriberCount == 0 && service.subscriberCount == 0 }
                try await until("the shell is gone") { shell == nil }
            }
        }

        @Test func `closing while the preferences are still being read starts no reader`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let gate = Gate()
            let visit = Visit(root: root, gate: gate)
            let app = visit.app
            let start = Task { await app.start() }
            try await until("the read has begun") { gate.entered }
            app.stopObserving()
            gate.open()
            await start.value
            try await Task.sleep(for: .milliseconds(50))
            #expect(visit.tunnel.subscriberCount == 0 && visit.service.subscriberCount == 0)
            #expect(app.uiWork == nil)
        }

        /// Done and a swipe or Escape all end in the view's disappearance.
        @Test func `the sheet ends its observers when it disappears`() throws {
            var root = URL(filePath: #filePath)
            for _ in 0 ..< 5 { root.deleteLastPathComponent() }
            let source = try String(contentsOf: root.appending(path: "Apps/WGEXMac/DebugUI/MacDebugView.swift"), encoding: .utf8)
            #expect(source.components(separatedBy: "await model.start()").count == 2)
            // A start whose sheet has gone already would have nobody to end it.
            #expect(source.contains("guard !Task.isCancelled else { return }\n                await model.start()\n"))
            #expect(source.contains(".onDisappear { model.stopObserving() }"))
        }
    }
#endif
