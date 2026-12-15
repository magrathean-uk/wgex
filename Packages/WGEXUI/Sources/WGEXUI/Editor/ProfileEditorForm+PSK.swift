// SPDX-License-Identifier: MIT
#if os(iOS)
    import SwiftUI

    extension ProfileEditorForm {
        @ViewBuilder package func pskActions(_ id: UUID, hasKey: Bool) -> some View {
            Button(EditorStrings.generatePSK) {
                if hasKey {
                    pskToRotate = id; confirmsPSKRotation = true
                } else {
                    model.rotatePresharedKey(peerID: id)
                }
            }
            .wgexControl(.editor, "generatePSK", label: EditorStrings.generatePSK)
            if hasKey {
                clearPSKButton(id)
            }
        }

        private func clearPSKButton(_ id: UUID) -> some View {
            Button(EditorStrings.clearPSK) { model.removePresharedKey(peerID: id) }.wgexControl(
                .editor,
                "clearPSK",
                label: EditorStrings.clearPSK,
            )
        }
    }
#endif
