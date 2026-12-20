// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// Edit as Text (SPEC 6.3, E7): the tunnel's WireGuard file, keys included, in a monospaced editor. The sheet owns the
    /// buffer and drops it on return to the form, on close and on app deactivation; nothing here stores or logs it.
    package struct MacEditAsTextView: View {
        @Binding private var text: String

        package init(text: Binding<String>) {
            _text = text
        }

        package var body: some View {
            TextEditor(text: $text)
                .font(MacDesign.body.monospaced())
                .foregroundStyle(MacDesign.text)
                .autocorrectionDisabled()
                .privacySensitive()
                .scrollContentBackground(.hidden)
                .padding(.vertical, MacDesign.Space.rowVertical + 3).padding(.horizontal, MacDesign.Space.rowHorizontal - 4)
                .macCard(padding: 0)
                .wgexControl(.editor, "configurationText", label: MacStrings.editAsText)
        }
    }

    /// The Edit as Text state is shared with the iPhone and iPad editor (`EditorTextSession`); these names stay for the Mac.
    package typealias MacTextSession = EditorTextSession
    package typealias MacTextProblems = EditorTextProblems
#endif
