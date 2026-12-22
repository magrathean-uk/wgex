// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit

    /// The launch inputs the decision reads, reduced from the launch Apple event by `MacLoginLaunch.signals(_:)`.
    public struct MacLaunchSignals: Equatable, Sendable {
        /// The event is an open-application event (a plain launch, not open-documents or open-URL).
        public var isOpenApplication: Bool
        /// keyAELaunchedAsLogInItem was present, as a parameter or as the keyAEPropData value or field.
        public var loginItemFlag: Bool
        /// The executable name of the process that sent the event, when the event names one.
        public var sender: String?

        public init(isOpenApplication: Bool, loginItemFlag: Bool, sender: String?) {
            self.isOpenApplication = isOpenApplication; self.loginItemFlag = loginItemFlag; self.sender = sender
        }

        /// The processes that open apps for the login session: login items and windows reopened at login.
        /// They never launch an app at the user's request, so either one marks a login launch on its own.
        public static let loginSessionSenders: Set<String> = ["loginwindow", "backgroundtaskmanagementagent"]

        /// A login launch is an open-application event that carries the login-item flag or comes from the login session.
        /// The flag alone is not trusted to be present: macOS may open a main-app login item without it.
        public var isLoginLaunch: Bool {
            guard isOpenApplication else { return false }
            if loginItemFlag {
                return true
            }
            guard let sender else { return false }
            return Self.loginSessionSenders.contains(sender.lowercased())
        }
    }

    /// What reaches the launch decision: the launch event (nil while AppKit has not made it current yet), or a reopen.
    public enum MacLaunchRequest: Equatable, Sendable {
        case launch(MacLaunchSignals?)
        case reopen(hasVisibleWindows: Bool)
    }

    /// The outcome of one launch request: the next presentation, the Dock state and whether the main window opens.
    public struct MacLaunchDecision: Equatable, Sendable {
        public var presentation: MacLaunchPresentation
        public var hidesDock: Bool
        public var opensWindow: Bool
    }

    /// How the app presents itself after launch. WGEX's home is its menu bar item (as in the official app): no launch opens
    /// the main window and no Dock icon shows unless "Show WGEX in the Dock" is on. The window opens when the user asks
    /// for it (the menu bar item, a reopen), for first-run setup and for a .conf or .zip the user opens.
    public struct MacLaunchPresentation: Equatable, Sendable {
        /// True from a login launch until the user opens the window or reactivates the app, and while the
        /// launch kind is still undecided. It keeps first-run setup from opening by itself at login.
        public private(set) var silent: Bool
        /// False until the launch event decided the kind (or the user asked for the window first).
        public private(set) var settled: Bool

        public init(isLoginLaunch: Bool) {
            silent = isLoginLaunch
            settled = true
        }

        private init(silent: Bool, settled: Bool) {
            self.silent = silent; self.settled = settled
        }

        /// Before the delegate has seen any launch event: nothing hidden, nothing decided.
        public static let unlaunched = MacLaunchPresentation(silent: false, settled: false)
        /// No launch event was current yet: stay silent until one decides.
        public static let awaitingEvent = MacLaunchPresentation(silent: true, settled: false)

        /// The pure launch decision. A launch event decides once and never opens the window by itself; a missing event
        /// keeps the launch silent and undecided; a later launch event never re-decides a settled launch. A reopen is the
        /// user asking for the window: it ends a silent launch and opens the window only when none is visible.
        public static func decide(
            _ request: MacLaunchRequest, from current: MacLaunchPresentation, showDockIcon: Bool,
        ) -> MacLaunchDecision {
            let hidesDock = !showDockIcon
            switch request {
            case let .launch(signals):
                guard !current.settled else {
                    return MacLaunchDecision(presentation: current, hidesDock: hidesDock, opensWindow: false)
                }
                guard let signals else {
                    return MacLaunchDecision(presentation: .awaitingEvent, hidesDock: hidesDock, opensWindow: false)
                }
                return MacLaunchDecision(
                    presentation: MacLaunchPresentation(isLoginLaunch: signals.isLoginLaunch),
                    hidesDock: hidesDock,
                    opensWindow: false,
                )
            case let .reopen(hasVisibleWindows):
                var next = current
                next.windowRequested()
                return MacLaunchDecision(presentation: next, hidesDock: hidesDock, opensWindow: !hasVisibleWindows)
            }
        }

        /// The Dock follows "Show WGEX in the Dock" alone, off by default.
        public func hidesDock(showDockIcon: Bool) -> Bool {
            !showDockIcon
        }

        public func activationPolicy(showDockIcon: Bool) -> NSApplication.ActivationPolicy {
            hidesDock(showDockIcon: showDockIcon) ? .accessory : .regular
        }

        /// The menu's Open, a reopen or any other request for the window ends the silent launch and settles an
        /// undecided one. Returns whether the presentation changed.
        @discardableResult
        public mutating func windowRequested() -> Bool {
            settled = true
            guard silent else { return false }
            silent = false
            return true
        }
    }
#endif
