// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(iOS)
    import SwiftUI
    import WGEXCore

    internal extension IOSAddTunnelSheet {
        // MARK: Delete the picked files

        /// After the last review of picked files was added: an export from the official app holds every private key in plain
        /// text, so the files are offered for deletion. Nothing is removed until Delete File; a refused removal keeps the
        /// offer and says where to delete the file.
        func pickedFileView(_ offer: IOSPickedFileOffer) -> some View {
            let many = offer.names.count > 1
            return Form {
                Section {
                    if offer.offersDeletion {
                        Text(PlatformStrings.pickedFileBody(offer.names))
                    }
                    // Each file is its own choice: ticked at first, and only the ticked ones are deleted.
                    if many {
                        ForEach(offer.files) { file in
                            Toggle(file.name, isOn: Binding(
                                get: { model.pickedFileOffer?.files.first { $0.id == file.id }?.isTicked ?? false },
                                set: { model.setPickedFile(file.id, ticked: $0) },
                            ))
                            .accessibilityIdentifier("wgex.pickedFiles.file")
                        }
                    }
                    ForEach(offer.notices, id: \.self) { Text($0) }
                    if offer.failed {
                        Text(PlatformStrings.pickedFileNotRemoved).foregroundStyle(IOSDesign.textSecondary)
                            .accessibilityIdentifier("wgex.pickedFiles.notRemoved")
                    }
                } header: {
                    Text(PlatformStrings.pickedFileTitle).textCase(nil)
                }
                Section {
                    if offer.offersDeletion {
                        // No default action: the destructive choice is never the one a stray tap lands on.
                        Button(many ? PlatformStrings.pickedFilesDeleteSelected : PlatformStrings.pickedFileDelete, role: .destructive) {
                            model.deletePickedFiles()
                            if model.closesAfterPickedFiles { onDone() }
                        }
                        .disabled(!offer.hasTicked)
                        .accessibilityIdentifier("wgex.pickedFiles.delete")
                        Button(many ? PlatformStrings.pickedFilesKeep : PlatformStrings.pickedFileKeep) {
                            model.keepPickedFiles()
                            if model.closesAfterPickedFiles { onDone() }
                        }
                        .accessibilityIdentifier("wgex.pickedFiles.keep")
                    } else {
                        Button(PlatformStrings.pickedFileDone) {
                            model.keepPickedFiles()
                            if model.closesAfterPickedFiles { onDone() }
                        }
                        .accessibilityIdentifier("wgex.pickedFiles.done")
                    }
                }
            }
            .formStyle(.iosCards)
            .navigationTitle(MacStrings.addATunnelTitle)
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarBackButtonHidden()
            .accessibilityIdentifier("wgex.pickedFiles")
        }
    }
#endif
