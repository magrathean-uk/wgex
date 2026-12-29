// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(iOS)
    import SwiftUI
    import WGEXCore

    /// Edit as Text on iPhone and iPad (owner decision 3a: the form and the raw text, one to one). The text view shows the
    /// tunnel's WireGuard file with the key values hidden until they are shown; applying it parses with the same checks as the
    /// Mac, and hook lines stay with the tunnel, kept but never run. The session drops the buffer on every way out.
    internal extension ProfileEditorForm {
        /// The card under the form that opens the text view.
        var textEntrySection: some View {
            editorSection(MacStrings.editAsText, showsHeader: false) {
                Button(MacStrings.editAsText, action: openText)
                    .wgexControl(.editor, "editAsText", label: MacStrings.editAsText)
                    .buttonStyle(.borderless)
                    .disabled(!model.canEditAsText)
                ForEach(textSession.notice, id: \.self) { EditorMessage($0, tone: .note) }
                if let textFailure {
                    EditorMessage(textFailure)
                }
            }
        }

        /// The text view: title, the monospaced buffer, its problems and notes, and the buttons that show keys and return to
        /// the form.
        var textContainer: some View {
            VStack(alignment: .leading, spacing: IOSDesign.Space.medium) {
                Text(title).font(IOSDesign.sheetTitle).foregroundStyle(IOSDesign.text).lineLimit(1).truncationMode(.middle)
                    .accessibilityAddTraits(.isHeader)
                TextEditor(text: $textSession.text)
                    .font(IOSDesign.key)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .privacySensitive()
                    .frame(minHeight: 240)
                    .wgexControl(.editor, "configurationText", label: MacStrings.editAsText)
                EditorMessage(textSession.keysHidden ? MacStrings.keysAreHiddenInTheText : EditorStrings.hookRetainedNotRun, tone: .note)
                ForEach(textSession.problems, id: \.self) { EditorMessage($0) }
                HStack {
                    let keysTitle = textSession.keysHidden ? MacStrings.showKeys : MacStrings.hideKeys
                    Button(keysTitle, action: toggleKeys).wgexControl(.editor, "showKeys", label: keysTitle)
                    Spacer()
                    Button(MacStrings.editAsForm, action: returnToForm)
                        .wgexControl(.editor, "editAsForm", label: MacStrings.editAsForm)
                }
            }
            .padding(.horizontal, IOSDesign.Grid.screenMargin)
        }

        func openText() {
            do {
                try textSession.open(model, hidingKeys: true)
                textFailure = nil
            } catch { textFailure = errorCopy(error) }
        }

        private func toggleKeys() {
            if textSession.keysHidden {
                textSession.showKeys(model)
            } else {
                textSession.hideKeys(model)
            }
        }

        /// Back to the form when the text parses; otherwise the text view stays and lists the problem.
        private func returnToForm() {
            _ = textSession.returnToForm(model)
        }
    }
#endif
