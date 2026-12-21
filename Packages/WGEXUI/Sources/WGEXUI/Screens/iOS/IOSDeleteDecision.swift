// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(iOS)
    import SwiftUI

    /// Strings for the first screen's selection prompt.
    internal enum IOSSelectionStrings {
        internal static let chooseTitle = "Choose a Tunnel"
        internal static let chooseDescription = "Choose a tunnel from the list to see it here."
        internal static let protectionTunnel = "Tunnel"

        internal static func appliesNextStart(_ name: String) -> String {
            "These are the saved protection settings for “\(name)”. They apply when it connects."
        }

        internal static let restartNow = "Restart now"

        internal static func appliesAfterRestart(_ name: String) -> String {
            "Saved. The change to “\(name)” applies after it restarts."
        }

        internal static func appliesNextStartRunning(_ name: String) -> String {
            "“\(name)” is connected now and keeps the settings it started with. A saved change applies after it restarts."
        }
    }

    /// The one deletion decision: the detail page, a swipe and list editing all present this alert, naming the tunnel and
    /// warning when it will be stopped. Deleting happens by identity, and only after the person confirms.
    internal struct IOSDeleteDecision<Model: IOSAppState>: ViewModifier {
        internal let model: Model
        @Binding internal var request: IOSDeletionRequest?
        internal let finished: () -> Void

        internal func body(content: Content) -> some View {
            content.alert(
                request?.title ?? "",
                isPresented: Binding(get: { request != nil }, set: { if !$0 { request = nil } }),
                presenting: request,
            ) { request in
                Button(request.confirmTitle, role: .destructive) {
                    Task {
                        await model.deleteProfiles(ids: request.profileIDs)
                        finished()
                    }
                }
                Button(MacStrings.cancel, role: .cancel) {}
            } message: { request in
                Text(request.message)
            }
        }
    }

    internal extension View {
        func iosDeleteDecision(
            model: some IOSAppState, request: Binding<IOSDeletionRequest?>, finished: @escaping () -> Void = {},
        ) -> some View {
            modifier(IOSDeleteDecision(model: model, request: request, finished: finished))
        }
    }
#endif
