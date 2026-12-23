// SPDX-License-Identifier: MIT

#if os(iOS)
    import SwiftUI
    import WGEXCore

    /// The editor's Exclusions group on iPhone and iPad (DEC-087): one entry per row with Remove, then a field and Add with
    /// the core's inline validation and the Mac editor's words. Where Force all traffic is on, the group says that the
    /// entries are kept but not applied.
    package struct IOSExclusionsSection: View {
        @Bindable package var model: ProfileEditorModel
        @State private var input = ""

        package init(model: ProfileEditorModel) {
            self.model = model
        }

        package var body: some View {
            let validation = model.exclusionValidation(input)
            Section {
                IOSListCardRows {
                    ForEach(model.draft.exclusions, id: \.self) { entry in
                        LabeledContent {
                            Button(MacStrings.removeExclusion, role: .destructive) { model.removeExclusion(entry) }
                                .wgexControl(
                                    .editor, "removeExclusion", label: MacStrings.removeExclusionNamed(entry), item: entry,
                                    inputLabel: MacStrings.removeExclusion,
                                )
                        } label: {
                            Text(entry).font(.body.monospaced()).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                                .wgexAX(.editor, "exclusion", label: entry, item: entry)
                        }
                    }
                    IOSFieldRow {
                        TextField(MacStrings.exclusions, text: $input, prompt: iosFieldPrompt(MacStrings.exclusionPlaceholder))
                            .labelsHidden().autocorrectionDisabled().textInputAutocapitalization(.never)
                            .keyboardType(.URL).font(.body.monospaced())
                            .submitLabel(.done)
                            .onSubmit(add)
                            .wgexControl(.editor, "exclusionInput", label: MacStrings.exclusionPlaceholder)
                    } label: {
                        Text(MacStrings.exclusions)
                    }
                    if let message = validation.message {
                        IOSRowCaption(message, tone: .error)
                            .wgexAX(.editor, "exclusionProblem", label: message)
                    }
                    Button(MacStrings.addExclusion, action: add)
                        .disabled(validation != .valid)
                        .wgexControl(.editor, "addExclusion", label: MacStrings.addExclusion)
                    IOSRowCaption(MacStrings.exclusionsNote)
                        .wgexAX(.editor, "exclusionsNote", label: MacStrings.exclusionsNote)
                    IOSRowCaption(MacStrings.exclusionNamesNote)
                        .wgexAX(.editor, "exclusionNamesNote", label: MacStrings.exclusionNamesNote)
                    if model.draft.protection.effectiveIOS.includeAllNetworks, !model.draft.exclusions.isEmpty {
                        IOSRowCaption(UserStrings.exclusionsForceAllTrafficWarning, tone: .caution)
                    }
                }
            } header: {
                IOSGroupHeading(MacStrings.exclusions).iosGridHeader()
            }
        }

        private func add() {
            if model.addExclusion(input) {
                input = ""
            }
        }
    }
#endif
