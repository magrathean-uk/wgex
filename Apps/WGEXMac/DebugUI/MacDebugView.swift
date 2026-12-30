// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

import SwiftUI
import WGEXUI

#if DEBUG
    import WGEXCore
    import WGEXTesting

    /// Always composes its own fakes, independently of the main app's launch arguments.
    public struct MacDebugView: View {
        public init() {}
        @State private var model = MacAppModel(arguments: ["-WGEXFakeBackend"])
        @State private var fixtureName = "Example · Mac"
        @State private var selectedScenario: MacFixtureScenario = .unprotected
        public var body: some View {
            NavigationStack {
                Form {
                    Section("DebugUI - fixture backend") {
                        Text("No service registration is performed by this window. All status changes are simulated.")
                        TextField("Fixture name", text: $fixtureName)
                            .disabled(MacAppModel.exampleFixtureURL == nil)
                        Button("Load fixture") { Task { await model.loadFixture(name: fixtureName) } }
                            .disabled(MacAppModel.exampleFixtureURL == nil)
                        if MacAppModel.exampleFixtureURL == nil {
                            Text(MacErrorCopy(.fixtureUnavailable).message)
                        }
                        // The harness has its own model, whose failures show nowhere else.
                        if let message = model.shell.operationMessage {
                            Text(message)
                        }
                        Picker("Status scenario", selection: $selectedScenario) {
                            ForEach(MacFixtureScenario.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                        }
                        Button("Publish fixture state") { publish() }
                        Button("Simulate downgrade detected") { model.shell.reportDowngrade() }
                        Text("Service registration: \(model.shell.serviceState.rawValue)")
                        Text("Tunnel phase: \(String(describing: model.shell.status.phase))")
                        Text(model.shell.presentation.primary)
                        Button(model.shell.presentation.action.title) { Task { await model.shell.toggleConnection() } }
                            .buttonStyle(.glassProminent)
                        EventsTimeline(events: model.shell.status.recentEvents)
                    }
                }.formStyle(.grouped)
            }
            .frame(minWidth: 600, minHeight: 640)
            .task {
                // Cancelled before it began: the sheet has closed already, and nothing would end what starts now.
                guard !Task.isCancelled else { return }
                await model.start()
            }
            // The observers hold the shell and outlive the task above. They end with the sheet, also when it closes while the
            // model is still loading.
            .onDisappear { model.stopObserving() }
        }

        private func publish() {
            let report = selectedScenario.report(at: Date())
            model.shell.receive(report.status, at: report.receivedAt)
            model.shell.tick(at: Date())
        }
    }

    public struct MacDebugWindowCommand: View {
        private let model: MacAppModel
        @Environment(\.openWindow) private var openWindow
        public init(model: MacAppModel) {
            self.model = model
        }

        public var body: some View {
            Button("Debug harness…") {
                model.showsDebug = true
                model.requestWindow(.reopen) { openWindow(id: "main") }
            }
        }
    }

    #Preview("1024 pt - chart and events toolbar") {
        let shell = MacShellModel(
            dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
            profiles: [TunnelProfile(name: "Preview")],
            status: .idle,
        )
        MacMainWindowView(model: shell).frame(width: 1024, height: 850)
    }
#endif

/// Debug is presented within the main window in development builds only.
internal struct MacDebugSheet: ViewModifier {
    internal let model: MacAppModel
    internal func body(content: Content) -> some View {
        #if DEBUG
            content.sheet(isPresented: Binding(get: { model.showsDebug }, set: { model.showsDebug = $0 })) {
                MacDebugView()
                    .toolbar { Button(MacStrings.done) { model.showsDebug = false } }
            }
        #else
            content
        #endif
    }
}
