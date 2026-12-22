// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXUI

    /// A file without an address or a server is reviewed as a tunnel to finish where drafts are stored, and is never activated
    /// from the review.
    @MainActor
    private struct ImportUnfinishedReviewTests {
        @Test(arguments: ["no-address", "no-peer", "empty-allowedips"])
        func `an unfinished file is added on the Mac with a warning and only ever added, not activated`(file: String) throws {
            let model = try ImportReviewModel(parsed: EditorFixtures.parsed(file))
            model.admitsDrafts = true
            #expect(model.canImport && model.errors.isEmpty && model.needsFinishing)
            let actions = MacImportAction.actions(for: model)
            #expect(actions.plain == nil && !actions.activates)
        }

        @Test func `the same file stays refused where a tunnel must be complete to be saved`() throws {
            let model = try ImportReviewModel(parsed: EditorFixtures.parsed("no-address"))
            #expect(!model.canImport && model.errors.contains { $0.code == .noAddresses })
        }

        @Test func `a finished file still offers Add and Add and Activate`() throws {
            let model = try ImportReviewModel(parsed: EditorFixtures.parsed("single-peer-full-tunnel"))
            model.admitsDrafts = true
            #expect(model.canImport && !model.needsFinishing)
            #expect(MacImportAction.actions(for: model).activates)
        }

        /// A saved tunnel `Home` that is complete and running, and a review of `file` under the same name.
        private func review(of file: String, runningSaved: Bool = true) throws -> (ImportReviewModel, saved: TunnelProfile) {
            let saved = try ImportReviewModel(parsed: EditorFixtures.parsed("single-peer-full-tunnel")).profile
            let model = try ImportReviewModel(parsed: EditorFixtures.parsed(file), existingProfiles: [saved])
            model.admitsDrafts = true
            model.name = saved.name
            model.isRunning = { $0 == saved.id && runningSaved }
            model.setReplacing(true)
            return (model, saved)
        }

        @Test(arguments: ["no-address", "no-peer", "empty-allowedips"])
        func `an unfinished file never replaces a running tunnel and only Add is offered`(file: String) throws {
            let (model, saved) = try review(of: file)
            #expect(model.needsFinishing && model.replacementCandidate == saved.id)
            #expect(model.replacementRefusedUnfinished && model.replacementTarget == nil && !model.replacementRestartsTunnel)
            #expect(model.canImport, "it can still be added as a new tunnel")
            #expect(MacImportAction.actions(for: model) == .init(plain: nil, primary: MacStrings.add, activates: false))
            #expect(MacImportAction.summary(for: model) == nil)
        }

        @Test func `a file where one server routes and another does not replaces a running tunnel and says it restarts`() throws {
            let (model, saved) = try review(of: "peer-routes-nothing")
            #expect(!model.needsFinishing && model.replacementTarget == saved.id && model.replacementRestartsTunnel)
            #expect(model.warnings.filter { $0.code == .noAllowedIPs }.map(\.message) == ["This peer routes nothing."])
            #expect(MacImportAction.actions(for: model).primary == MacStrings.replaceAndRestartAction(saved.name))
        }

        @Test func `the export sheet lists what another device can import before the copy without keys`() {
            #expect(ExportOption.allCases == [.file, .qr, .shareWithoutKeys])
        }
    }
#endif
