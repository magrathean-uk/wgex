// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// The one line and one button the menu bar menu and the window show while the background service cannot run a tunnel
    /// because macOS has not approved it or it is not installed. The button opens System Settings > General > Login Items &
    /// Extensions directly, so no tunnel needs to be selected first. Nothing is shown while the service is enabled (a
    /// service that is enabled but not answering has its own line) and nothing under the host guard, which says why elsewhere.
    ///
    /// After an update the app is newer than the service (`updateAvailable`): the service must be updated, with an
    /// administrator prompt, before a tunnel can connect. That has its own notice, shown while the service is otherwise
    /// enabled, in the window and the menu. While a tunnel is active it also says what the hand-off does to it: the old
    /// service stops the tunnel (keeping the kill switch rules and the intent) and the new one starts it again.
    public struct MacServiceNotice: Equatable, Sendable {
        public enum Action: Equatable, Sendable { case openApproval, updateService }

        public let action: Action
        public let line: String
        public let button: String

        public init?(state: ServiceState, hostGuarded: Bool, updateAvailable: Bool = false, tunnelActive: Bool = false) {
            guard !hostGuarded else { return nil }
            switch state {
            case .enabled:
                guard updateAvailable else { return nil }
                line = MacStrings.serviceNeedsUpdateLine(tunnelActive: tunnelActive)
                button = MacStrings.updateServiceEllipsis
                action = .updateService
                return
            case .requiresApproval: line = MacStrings.serviceNotApproved
            case .notRegistered, .notFound: line = MacStrings.serviceNotInstalled
            }
            button = MacStrings.openLoginItemsSettings
            action = .openApproval
        }
    }

    public extension MacShellModel {
        /// The service notice for the current state, or nil when the service needs nothing from the user.
        var serviceNotice: MacServiceNotice? {
            MacServiceNotice(
                state: serviceState, hostGuarded: hostGuarded, updateAvailable: updateAvailable, tunnelActive: activeProfileID != nil,
            )
        }

        /// Notices approval without a relaunch: while the service is not enabled the registration is read again every
        /// `interval`, so turning WGEX on in System Settings is seen even when the app is never brought to the front. Runs
        /// until cancelled; `sleep` is the test seam.
        func watchServiceApproval(
            every interval: Duration = .seconds(2),
            sleep: @escaping (Duration) async throws -> Void = { try await Task.sleep(for: $0) },
        ) async {
            while !Task.isCancelled {
                if serviceState != .enabled, !hostGuarded, !busy {
                    await refreshService()
                }
                do { try await sleep(interval) } catch { return }
            }
        }
    }

    /// The window's notice: one line, one button, above whichever page is showing.
    package struct MacServiceNoticeRow: View {
        @Bindable package var model: MacShellModel

        package var body: some View {
            if let notice = model.serviceNotice {
                GroupBox {
                    HStack(alignment: .firstTextBaseline, spacing: 12) {
                        Text(notice.line).fixedSize(horizontal: false, vertical: true)
                            .wgexAX(.main, "serviceNotice", label: notice.line)
                        Spacer(minLength: 12)
                        switch notice.action {
                        case .openApproval:
                            Button(notice.button) { model.openApproval() }
                                .wgexControl(.main, "openLoginItems", label: notice.button)
                                .lineLimit(1).fixedSize()
                        case .updateService:
                            Button(notice.button) { Task { await model.finishUpdate() } }
                                .wgexControl(.main, "updateService", label: notice.button)
                                .lineLimit(1).fixedSize()
                                .disabled(model.busy)
                        }
                    }
                }
                .accessibilityElement(children: .contain)
            }
        }
    }
#endif
