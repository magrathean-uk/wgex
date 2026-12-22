// SPDX-License-Identifier: MIT

#if os(iOS)
    import SwiftUI

    package extension View {
        /// iPad: a file dragged onto this view is imported like a picked file. Only file URLs are taken; the file is read where it
        /// is, so the later offer to delete it removes the person's own file and not a copy.
        func iosFileDrop(_ perform: @escaping ([URL]) -> Bool) -> some View {
            dropDestination(for: URL.self) { urls, _ in
                let files = urls.filter(\.isFileURL)
                guard !files.isEmpty else { return false }
                return perform(files)
            }
        }
    }
#endif
