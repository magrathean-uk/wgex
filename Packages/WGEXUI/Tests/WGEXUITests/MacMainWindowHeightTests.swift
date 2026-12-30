// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import SwiftUI
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// The main window's columns keep to the window's height, whatever text the page shows. Wrapping text
    /// measured without a width once made both columns taller than the window, with the top of the page and the sidebar cut off.
    @MainActor
    private struct MacMainWindowHeightTests {
        private func splitHeight(_ view: NSView) -> CGFloat? {
            view is NSSplitView ? view.frame.height : view.subviews.compactMap { splitHeight($0) }.max()
        }

        private func columnsHeight(_ model: MacShellModel) throws -> CGFloat {
            _ = NSApplication.shared
            let window = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 1024, height: 640), styleMask: [.titled, .resizable, .fullSizeContentView],
                backing: .buffered, defer: false,
            )
            window.isReleasedWhenClosed = false
            defer { window.close() }
            let host = NSHostingView(rootView: MacMainWindowView(model: model))
            host.sizingOptions = []
            window.contentView = host
            window.setContentSize(NSSize(width: 1024, height: 640))
            for _ in 0 ..< 3 {
                host.layoutSubtreeIfNeeded()
                RunLoop.main.run(until: Date().addingTimeInterval(0.1))
            }
            return try #require(splitHeight(host))
        }

        private func model(_ profiles: [TunnelProfile]) -> MacShellModel {
            MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: profiles,
            )
        }

        @Test func `the empty window keeps its columns inside the window`() throws {
            #expect(try columnsHeight(model([])) <= 640)
        }

        @Test func `the kill switch choice after the first tunnel keeps the columns inside the window`() throws {
            let tunnel = TunnelProfile(name: "Fixture")
            let shell = model([tunnel])
            shell.tunnelAddedOutsideMigration(tunnel.id)
            #expect(try columnsHeight(shell) <= 640)
        }
    }
#endif
