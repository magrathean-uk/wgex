// SPDX-License-Identifier: MIT

import Foundation

/// Copy for the Command line tool rows in General.
public nonisolated extension MacStrings {
    static let commandLineTool = "Command line tool"
    static let copyPath = "Copy Path"
    static let useFromTerminal = "Use it from Terminal"
    static let copyCommand = "Copy Command"

    static let commandLineCatalogue: [String] = [commandLineTool, copyPath, useFromTerminal, copyCommand]

    /// Why the one line is safe to paste.
    static func linkIntoPathNote(_ link: String) -> String {
        "Paste the command in Terminal to link wgex into \(link). It stops without changing anything if that name is already taken by a file, a folder or a link."
    }
}
