// SPDX-License-Identifier: MIT

import Foundation

/// Words and the address for reporting a problem from the iPhone and iPad About page. Nothing is sent by the app: the
/// person opens the issues page and attaches the diagnostics file themselves.
public nonisolated enum HelpCopy {
    public static let reportURL = URL(string: "https://github.com/magrathean-uk/wgex/issues")!
    public static let sectionTitle = "Help"
    public static let reportTitle = "Report a problem"
    public static let reportNote =
        "Opens the WGEX issues page on GitHub in your browser. WGEX sends nothing itself. Export the diagnostics, then attach the file to your report yourself."
    /// The privacy policy in the project's repository; opening it is all the row does.
    public static let privacyURL = URL(string: "https://github.com/magrathean-uk/wgex/blob/main/docs/privacy.md")!
    public static let privacyTitle = "Privacy Policy"
    public static let exportTitle = "Export diagnostics"
    public static let exportNote =
        "Saves a text file with the app and engine versions and the app and tunnel log. Keys and configuration text are not in it. Nothing is uploaded."
    public static let previewTitle = "WGEX Diagnostics"

    /// "WGEX-diagnostics-20261220T101500Z.txt"
    public static func diagnosticsFilename(at date: Date) -> String {
        let stamp = date.formatted(
            Date.ISO8601FormatStyle(timeZone: .gmt).year().month().day().dateSeparator(.omitted)
                .time(includingFractionalSeconds: false).timeSeparator(.omitted),
        )
        return "WGEX-diagnostics-\(stamp)Z.txt"
    }
}

/// The text of the diagnostics file: a short header, then the shared log as the log export wrote it.
public nonisolated enum DiagnosticsReport {
    public static func data(log: Data, appVersion: String, engineVersion: String) -> Data {
        var text = Data("# WGEX diagnostics\n# App: \(appVersion)\n# WireGuard engine: \(engineVersion)\n".utf8)
        text.append(Data("# Attach this file to your report yourself. WGEX does not upload it.\n\n".utf8))
        text.append(log)
        return text
    }
}
