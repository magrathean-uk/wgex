// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(iOS)
    import SwiftUI

    /// The bundled third-party notices as selectable, scrollable text (pushed from About). Plain text of a Markdown file.
    internal struct IOSAcknowledgementsPage: View {
        internal let text: String

        internal var body: some View {
            ScrollView {
                Text(text)
                    .font(.footnote).monospaced()
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(IOSDesign.Space.page)
            }
            .background(IOSDesign.pageBackground)
            .navigationTitle(MacStrings.acknowledgements)
            .navigationBarTitleDisplayMode(.inline)
            .accessibilityIdentifier("wgex.about.acknowledgements.text")
        }
    }
#endif
