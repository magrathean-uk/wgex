// SPDX-License-Identifier: MIT

#if os(iOS)
    import SwiftUI

    /// Strings for the first screen's selection prompt.
    enum IOSSelectionStrings {
        static let chooseTitle = "Choose a Tunnel"
        static let chooseDescription = "Choose a tunnel from the list to see it here."
        static let protectionTunnel = "Tunnel"

        static func appliesNextStart(_ name: String) -> String {
            "These are the saved protection settings for “\(name)”. They apply when it connects."
        }

        static let restartNow = "Restart now"

        static func appliesAfterRestart(_ name: String) -> String {
            "Saved. The change to “\(name)” applies after it restarts."
        }

        static func appliesNextStartRunning(_ name: String) -> String {
            "“\(name)” is connected now and keeps the settings it started with. A saved change applies after it restarts."
        }
    }

    /// The one deletion decision: the detail page, a swipe and list editing all present this alert, naming the tunnel and
    /// warning when it will be stopped. Deleting happens by identity, and only after the person confirms.
    struct IOSDeleteDecision<Model: IOSAppState>: ViewModifier {
        let model: Model
        @Binding var request: IOSDeletionRequest?
        let finished: () -> Void

        func body(content: Content) -> some View {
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

    extension View {
        func iosDeleteDecision(
            model: some IOSAppState, request: Binding<IOSDeletionRequest?>, finished: @escaping () -> Void = {},
        ) -> some View {
            modifier(IOSDeleteDecision(model: model, request: request, finished: finished))
        }
    }
#endif
