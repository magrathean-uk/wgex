// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

#if os(macOS)
    import AppKit
    import Foundation
    import SwiftUI

    /// Where the `wgex` tool is and how to put it on the PATH. The facts are pure so a test can run the command text through a
    /// real shell.
    public nonisolated enum CommandLineToolLink {
        /// Where the link goes. Fixed: never taken from user input.
        public static let linkPath = "/usr/local/bin/wgex"

        /// The tool inside an app bundle.
        public static func toolPath(inBundle bundle: URL) -> String {
            bundle.appendingPathComponent("Contents/Helpers/wgex").path
        }

        /// `path` as one POSIX shell word, whatever it contains: inside single quotes only the quote itself needs care.
        public static func shellWord(_ path: String) -> String {
            "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }

        /// One line to run in Terminal. It stops, changing nothing, when the link name is taken in any form (a file, a folder or
        /// a link, including a link to a folder). `ln -sh` also refuses to follow such a link: plain `ln -s` would create the
        /// link inside the folder it points to, as the administrator. No `-f`, so nothing is ever replaced.
        public static func command(toolPath: String, link: String = linkPath) -> String {
            let name = shellWord(link)
            let folder = shellWord(URL(fileURLWithPath: link).deletingLastPathComponent().path)
            return "if [ -e \(name) ] || [ -L \(name) ]; then echo \(shellWord(link + " already exists; nothing changed")); "
                + "else sudo mkdir -p \(folder) && sudo ln -sh \(shellWord(toolPath)) \(name); fi"
        }
    }

    /// The "Command line tool" rows of General: the tool's path with Copy, and the one line that links it into /usr/local/bin.
    /// Linking needs an administrator, and the app's existing administrator approval is for the background service only, so
    /// the line is for the person to run.
    internal struct MacCommandLineToolRows: View {
        internal let toolPath: String

        internal init(toolPath: String = CommandLineToolLink.toolPath(inBundle: Bundle.main.bundleURL)) {
            self.toolPath = toolPath
        }

        internal var body: some View {
            Section {
                MacControlRow {
                    Button(MacStrings.copyPath) { Self.copy(toolPath) }
                } label: {
                    Text(MacStrings.commandLineTool).lineLimit(1)
                    Text(toolPath).textSelection(.enabled).lineLimit(2).truncationMode(.middle)
                }
                MacControlRow {
                    Button(MacStrings.copyCommand) { Self.copy(CommandLineToolLink.command(toolPath: toolPath)) }
                } label: {
                    Text(MacStrings.useFromTerminal).lineLimit(1)
                    Text(MacStrings.linkIntoPathNote(CommandLineToolLink.linkPath))
                }
            } footer: {
                Text(CommandLineToolLink.command(toolPath: toolPath))
                    .font(.system(.caption, design: .monospaced)).foregroundStyle(MacDesign.label2).textSelection(.enabled)
            }
        }

        private static func copy(_ text: String) {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
        }
    }
#endif
