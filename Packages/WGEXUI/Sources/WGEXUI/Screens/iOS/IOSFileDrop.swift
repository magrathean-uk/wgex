// SPDX-License-Identifier: MIT

#if os(iOS)
    import SwiftUI
    import UniformTypeIdentifiers

    /// A dropped file, taken through a file representation that asks to open it where it is. Only a file the system really opened
    /// in place is the person's original; anything else is copied into WGEX's own temporary folder, where it is read once and
    /// removed, and is never offered for deletion (the original stays in Files, and the sheet says so).
    private struct DroppedItem: Transferable {
        let file: IOSDroppedFile

        static var transferRepresentation: some TransferRepresentation {
            FileRepresentation(importedContentType: .data, shouldAttemptToOpenInPlace: true) { received in
                guard !received.isOriginalFile else { return DroppedItem(file: IOSDroppedFile(url: received.file, isOriginal: true)) }
                let folder = FileManager.default.temporaryDirectory
                    .appendingPathComponent(IOSDroppedFile.copyFolderPrefix + UUID().uuidString, isDirectory: true)
                try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
                let copy = folder.appendingPathComponent(received.file.lastPathComponent)
                try FileManager.default.copyItem(at: received.file, to: copy)
                return DroppedItem(file: IOSDroppedFile(url: copy, isOriginal: false))
            }
        }
    }

    package extension View {
        /// iPad: a file dragged onto this view is imported like a picked file. Only files are taken. The file is read where it is
        /// when the system allows that, so the later offer to delete it removes the person's own file; a copy is never offered.
        func iosFileDrop(_ perform: @escaping ([IOSDroppedFile]) -> Bool) -> some View {
            dropDestination(for: DroppedItem.self) { items, _ in
                let files = items.map(\.file).filter(\.url.isFileURL)
                guard !files.isEmpty else { return false }
                return IOSDroppedFile.deliver(files, to: perform)
            }
        }
    }
#endif
