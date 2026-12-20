// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXUI

/// #37: a save the owner has not finished, or has rejected, never leaves the draft clean.
private struct EditorSaveStageTests {
    private struct Refused: Error {}

    private func editor() throws -> ProfileEditorModel {
        let parsed = try EditorFixtures.parsed()
        return try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
    }

    @Test
    func `a rejected save keeps the draft dirty and a retry can succeed`() async throws {
        let model = try editor()
        model.draft.name = "Renamed"
        #expect(model.isDirty)
        await #expect(throws: Refused.self) { try await model.save { _, _ in throw Refused() } }
        #expect(model.isDirty)
        #expect(model.draft.name == "Renamed")
        #expect(!model.isSaving)
        guard case .failed = model.saveStage else { Issue.record("expected failed, got \(model.saveStage)"); return }
        // Cancel still recognises the unsaved edits.
        #expect(!model.requestDiscard())
        #expect(model.showsDiscardConfirmation)
        try await model.save { _, _ in }
        #expect(!model.isDirty)
        #expect(model.saveStage == .saved)
    }

    @Test
    func `a rejected save names the owner's reason`() async throws {
        let model = try editor()
        model.draft.name = "Renamed"
        let rejected = EditorSaveRejected(message: "“Renamed” was not saved.")
        await #expect(throws: EditorSaveRejected.self) { try await model.save { _, _ in throw rejected } }
        #expect(model.saveStage == .failed("“Renamed” was not saved."))
    }

    @Test
    func `an unconfirmed save is not a saved one`() async throws {
        let model = try editor()
        model.draft.name = "Renamed"
        let unconfirmed = EditorSaveUnconfirmed(message: "Not confirmed.")
        await #expect(throws: EditorSaveUnconfirmed.self) { try await model.save { _, _ in throw unconfirmed } }
        #expect(model.isDirty)
        #expect(model.saveStage == .unconfirmed("Not confirmed."))
        #expect(!model.saveStage.isWorking)
    }

    @Test
    func `saving and applying are working stages and agree with the busy flag`() async throws {
        let model = try editor()
        model.draft.name = "Renamed"
        #expect(model.saveStage == .idle)
        var observed: [EditorSaveStage] = []
        var busy: [Bool] = []
        try await model.save { _, _ in
            observed.append(model.saveStage); busy.append(model.isSaving)
            model.noteApplying()
            observed.append(model.saveStage); busy.append(model.isSaving)
        }
        #expect(observed == [.saving, .applying])
        #expect(busy == [true, true])
        let allWorking = observed.allSatisfy { $0.isWorking }
        #expect(allWorking)
        #expect(model.saveStage == .saved && !model.isSaving)
    }

    @Test
    func `noteApplying outside a save changes nothing`() throws {
        let model = try editor()
        model.noteApplying()
        #expect(model.saveStage == .idle)
    }

    @Test
    func `the draft is marked saved only after the callback returns`() async throws {
        let model = try editor()
        model.draft.name = "Renamed"
        var dirtyDuring = false
        try await model.save { _, _ in dirtyDuring = model.isDirty }
        #expect(dirtyDuring)
        #expect(!model.isDirty)
    }
}
