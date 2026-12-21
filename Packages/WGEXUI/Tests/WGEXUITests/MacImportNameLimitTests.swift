// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXUI

    @MainActor
    private struct MacImportNameLimitTests {
        @Test func `a file named over the limit imports for review and renaming unblocks it`() throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            let long = String(String(repeating: "office ", count: 19).prefix(129))
            let file = root.appendingPathComponent("\(long).conf")
            try Data(EditorFixtures.bytes()).write(to: file)
            let app = MacAppModel(arguments: ["-WGEXFakeBackend"], container: root)
            app.importURLs([file])
            let review = try #require(app.importReviews.first)
            #expect(review.name == long)
            #expect(review.nameHasError && !review.canImport)
            #expect(review.errors.map(\.message).contains(UserStrings.nameTooLong))
            review.name = String(long.prefix(128)).trimmingCharacters(in: .whitespaces)
            #expect(!review.nameHasError && review.canImport)
        }
    }
#endif
