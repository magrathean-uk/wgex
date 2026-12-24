// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// The one line and one button the menu bar menu and the window show while the background service cannot run a tunnel
    /// because macOS has not approved it, it is not installed, or the app is not secured yet. For a missing approval the button
    /// opens System Settings > General > Login Items & Extensions directly; for the other two it opens the Background Service
    /// page, which leads with the step that solves them. No tunnel needs to be selected first. Nothing is shown while the
    /// service needs nothing (a service that is enabled but not answering has its own line) and nothing under the host guard,
    /// which says why elsewhere.
    ///
    /// After an update the app is newer than the service (`updateAvailable`): the service must be updated, with an
    /// administrator prompt, before a tunnel can connect. That has its own notice, shown while the service is otherwise
    /// enabled, in the window and the menu. While a tunnel is active it also says what the hand-off does to it: the old
    /// service stops the tunnel (keeping the kill switch rules and the intent) and the new one starts it again.
    public struct MacServiceNotice: Equatable, Sendable {
        public enum Action: Equatable, Sendable { case openApproval, openServicePage, updateService }

        public let action: Action
        public let line: String
        public let button: String

        public init?(
            state: ServiceState, hostGuarded: Bool, updateAvailable: Bool = false, install: SecureInstallState = .notReporting,
            tunnelActive: Bool = false,
        ) {
            guard !hostGuarded else { return nil }
            switch state {
            case .enabled where updateAvailable:
                line = MacStrings.serviceNeedsUpdateLine(tunnelActive: tunnelActive)
                button = MacStrings.updateServiceEllipsis
                action = .updateService
            case .enabled:
                guard case .needsAttention = install else { return nil }
                line = MacStrings.secureInstallNeededSecureThe
                button = MacStrings.openBackgroundService
                action = .openServicePage
            case .requiresApproval:
                line = MacStrings.serviceNotApproved
                button = MacStrings.openLoginItemsSettings
                action = .openApproval
            case .notRegistered, .notFound:
                line = MacStrings.serviceNotInstalled
                button = MacStrings.openBackgroundService
                action = .openServicePage
            }
        }
    }

    /// Why nothing can be activated while the status reads Unknown: the one cause the tunnel page and the menu both name. The
    /// Background Service page has the button that resolves it.
    public enum MacServiceObstacle: Equatable, Sendable {
        case notAnswering
        /// The service answers, but what it reports cannot be verified, and WGEX has no cause to name.
        case unverified
        /// A cause WGEX can name: the versions do not fit, or the check of where and how the app is installed failed.
        case needsAttention(title: String, detail: String)

        /// One short line, for the menu.
        public var title: String {
            switch self {
            case .notAnswering: MacStrings.menuServiceUnavailable
            case .unverified: PhaseStrings.serviceAnswersUnverified
            case let .needsAttention(title, _): title
            }
        }
    }

    public extension MacShellModel {
        /// The service notice for the current state, or nil when the service needs nothing from the user.
        var serviceNotice: MacServiceNotice? {
            MacServiceNotice(
                state: serviceState, hostGuarded: hostGuarded, updateAvailable: updateAvailable, install: secureInstall,
                tunnelActive: activeProfileID != nil,
            )
        }

        /// What is in the way while the status reads Unknown and no `serviceNotice` says so already.
        var serviceObstacle: MacServiceObstacle {
            // Answering with unverified information is not the same as no answer (#30).
            guard status.serviceResponding, !presentation.isStale else {
                if appTooOld {
                    return .needsAttention(
                        title: MacStrings.appTooOldTitle, detail: MacStrings.appTooOldConsequence + " " + MacStrings.appTooOldAction,
                    )
                }
                return downgradeDetected
                    ? .needsAttention(title: MacStrings.downgradeDetected, detail: UserStrings.downgradeDetected) : .notAnswering
            }
            guard case .needsAttention = secureInstall else { return .unverified }
            return .needsAttention(title: secureInstall.title, detail: secureInstall.detail)
        }

        /// Notices approval without a relaunch: while the service is not enabled the registration is read again every
        /// `interval`, so turning WGEX on in System Settings is seen even when the app is never brought to the front. While it
        /// is enabled nothing wakes: the reads start again when `receiveService` reports another state. Runs until cancelled or
        /// until `sleep`, the test seam, throws.
        func watchServiceApproval(
            every interval: Duration = .seconds(2),
            sleep: @escaping (Duration) async throws -> Void = { try await Task.sleep(for: $0) },
        ) async {
            guard !hostGuarded else { return }
            let (lapses, lapsed) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
            serviceLapsed = lapsed
            lapsed.yield()
            for await _ in lapses {
                while serviceState != .enabled, !Task.isCancelled {
                    if !busy {
                        await refreshService()
                    }
                    guard serviceState != .enabled else { break }
                    do { try await sleep(interval) } catch { return }
                }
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
                        case .openServicePage:
                            // On the page itself the step that solves it is already in view.
                            if model.windowSelection != .settings(.service) {
                                Button(notice.button) { model.windowSelection = .settings(.service) }
                                    .wgexControl(.main, "openServicePage", label: notice.button)
                                    .lineLimit(1).fixedSize()
                            }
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
