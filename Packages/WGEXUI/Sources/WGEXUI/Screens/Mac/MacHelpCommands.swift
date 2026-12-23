// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation

    /// What the update command offers right now: "Check for Updates…", "Install Update and Restart…" once a download waits, or
    /// "Install Update…" when installing it needs an administrator.
    public struct MacUpdateCommand: Equatable, Sendable {
        public var title: String
        public var enabled: Bool

        public init(title: String, enabled: Bool) {
            self.title = title; self.enabled = enabled
        }
    }

    public extension MacShellModel {
        /// The update command for this build, or nil when the build has no update feed (Debug and Lab builds never do).
        var updateCommand: MacUpdateCommand? {
            updateCommandProvider?()
        }

        /// Opens the Log page and its diagnostics export sheet; the app opens the window.
        func showDiagnosticsExport() {
            windowSelection = .settings(.diagnostics)
            presentsDiagnosticsExport = true
        }
    }

    /// Help: where "Report a Problem…" goes.
    public enum MacHelp {
        /// The project's GitHub issues page. Opening it is the only thing the command does; nothing is attached or sent.
        public static let issuesAddress = "https://github.com/magrathean-uk/wgex/issues"

        public static var issuesURL: URL? {
            URL(string: issuesAddress)
        }

        /// The privacy policy page in the project's repository; the Help menu and About open it in the browser.
        public static let privacyURL = HelpCopy.privacyURL
    }
#endif
