// SPDX-License-Identifier: MIT
#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXUI

    @MainActor
    private struct MacImportReplacementTests {
        /// Two saved tunnels, A and B, matched by name only: the incoming key is neither's.
        private func rig(running: Set<UUID> = []) throws -> (ImportReviewModel, a: TunnelProfile, b: TunnelProfile) {
            let parsed = try EditorFixtures.parsed()
            let base = parsed.profile
            var interfaceA = base.interface
            interfaceA.publicKey = try PublicKey(rawValue: Data(repeating: 75, count: 32))
            let a = TunnelProfile(
                id: UUID(), name: "A", interface: interfaceA, peers: base.peers, secrets: base.secrets,
                protection: base.protection,
            )
            var otherInterface = base.interface
            otherInterface.publicKey = try PublicKey(rawValue: Data(repeating: 76, count: 32))
            let b = TunnelProfile(
                id: UUID(), name: "B", interface: otherInterface, peers: base.peers, secrets: base.secrets,
                protection: base.protection,
            )
            let model = ImportReviewModel(parsed: consume parsed, existingProfiles: [a, b])
            model.isRunning = { running.contains($0) }
            return (model, a, b)
        }

        @Test
        func `a decision to replace A does not carry over when the name is changed to B`() throws {
            let (model, a, b) = try rig()
            model.name = "A"
            model.setReplacing(true)
            #expect(model.replacementTarget == a.id)
            model.name = "B"
            #expect(model.replacementCandidate == b.id)
            #expect(model.replacementTarget == nil)
            #expect(!model.isReplacing)
            #expect(model.replacementName == nil)
            #expect(MacImportAction.actions(for: model).primary == MacStrings.addAndActivate)
            // Only an explicit new decision makes B the target.
            model.setReplacing(true)
            #expect(model.replacementTarget == b.id)
        }

        @Test
        func `a decision to replace A that still matches A by key keeps A and never moves to B`() throws {
            let (model, a, b) = try rig()
            model.name = "A"
            model.existingProfiles[0].interface.publicKey = model.profile.interface.publicKey
            model.setReplacing(true)
            model.name = "B"
            // A still matches by key and comes first, so A is still what the review shows and what Return would replace.
            #expect(model.replacementTarget == a.id)
            #expect(model.replacementTarget != b.id)
            #expect(model.replacementName == "A")
        }

        @Test
        func `a new item, a replacement and a running replacement each say what they do`() throws {
            let new = try rig()
            new.0.name = "Fresh"
            let fresh = new.0
            #expect(MacImportAction.actions(for: fresh) == .init(
                plain: MacStrings.add, primary: MacStrings.addAndActivate, activates: true,
            ))
            #expect(MacImportAction.summary(for: fresh) == nil)

            let (replacing, a, _) = try rig()
            replacing.name = "A"
            replacing.setReplacing(true)
            #expect(MacImportAction.actions(for: replacing) == .init(
                plain: "Replace “A”", primary: "Replace “A” and Activate", activates: true,
            ))
            #expect(MacImportAction.summary(for: replacing) == MacStrings.replacementSummary("A"))
            #expect(replacing.replacementTarget == a.id)

            let (running, a2, _) = try rig(running: [])
            running.name = "A"
            running.isRunning = { $0 == a2.id }
            running.setReplacing(true)
            #expect(MacImportAction.actions(for: running) == .init(
                plain: nil, primary: "Replace “A” and Restart", activates: false,
            ))
            #expect(MacImportAction.summary(for: running) == MacStrings.runningReplacementSummary("A"))
        }

        @Test
        func `losing the candidate or cancelling leaves the decision void and the list unchanged`() throws {
            let (model, a, b) = try rig()
            model.name = "A"
            model.setReplacing(true)
            let before = model.existingProfiles
            model.existingProfiles = [b]
            #expect(model.replacementTarget == nil)
            #expect(model.replacementName == nil)
            model.existingProfiles = before
            #expect(model.replacementTarget == a.id)
            model.setReplacing(false)
            #expect(model.replacementTarget == nil)
            #expect(model.existingProfiles == before)
        }

        @Test
        func `confirming a stale decision hands the owner no replacement target`() throws {
            let (model, a, _) = try rig()
            model.name = "A"
            model.setReplacing(true)
            try #require(model.replacementTarget == a.id)
            model.name = "B"
            var targets: [UUID?] = []
            #expect(model.confirm { _, _ in targets.append(model.replacementTarget) })
            #expect(targets == [nil])
        }
    }
#endif
