// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// #13: a restored tunnel is still there after a restart and connects; an export that cannot finish keeps the previous one;
    /// support output never holds a configuration.
    @MainActor
    @Suite("B7 restore, failure and support output", .timeLimit(.minutes(2)))
    private struct RoundTripMacRestoreTests {
        private func populated() async throws -> MacRig {
            let rig = try MacRig()
            try rig.importFiles([
                ("Home.conf", RoundTripKit.config(seed: 1, extra: "PostUp = echo up\n# WGEX-Exclude = 198.51.100.0/24\n")),
                ("Office.conf", RoundTripKit.config(seed: 2, peers: 3)),
            ])
            await rig.addAll()
            return rig
        }

        @Test
        func `a tunnel restored from an export is there after a restart and connects`() async throws {
            let source = try await populated()
            defer { try? FileManager.default.removeItem(at: source.root) }
            let archive = source.root.appendingPathComponent("all.zip")
            #expect(await source.app.exportAll(to: archive))
            let first = try MacRig()
            defer { try? FileManager.default.removeItem(at: first.root) }
            first.app.importURLs([archive])
            await first.addAll()
            let restored = first.app.shell.profiles.sorted { $0.name < $1.name }
            #expect(restored.map(\.name) == ["Home", "Office"])
            // The restart: a new app over the same container and the same secret store.
            let second = try MacRig(root: first.root, secrets: first.secrets)
            await second.app.start()
            defer { second.app.stopObserving() }
            #expect(second.app.shell.profiles.sorted { $0.name < $1.name } == restored)
            // Keys come back with them: the export of the restarted app is the export of the first.
            #expect(try await second.exports() == first.exports())
            let home = try #require(second.app.shell.profiles.first { $0.name == "Home" })
            second.app.shell.selectedProfileID = home.id
            await second.app.shell.toggleConnection()
            #expect(second.backend.calls.contains(.start(home.id, transport: nil)) || second.backend.calls.contains { call in
                if case let .start(id, _) = call { id == home.id } else { false }
            }, "\(second.backend.calls)")
            #expect(second.app.shell.operationMessage == nil)
        }

        @Test
        func `an export that cannot read a key fails whole and keeps the previous archive`() async throws {
            let rig = try await populated()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let archive = rig.root.appendingPathComponent("keep.zip")
            #expect(await rig.app.exportAll(to: archive))
            let before = try Data(contentsOf: archive)
            // One tunnel's key is gone from the secret store.
            let victim = try #require(rig.app.shell.profiles.first { $0.name == "Office" })
            guard case let .daemonStore(id) = victim.secrets.privateKey else { Issue.record("unexpected reference"); return }
            try await rig.secrets.delete(SecretID(profileID: victim.id, kind: .privateKey, id: id))
            #expect(await !rig.app.exportAll(to: archive))
            #expect(rig.app.exportAllOutcome == .failed(.archiveTunnelUnreadable(name: "Office")))
            #expect(rig.app.exportAllMessage?.contains("“Office”") == true, "the message names the tunnel that stopped it")
            #expect(try Data(contentsOf: archive) == before)
            #expect(try RoundTripKit.leftovers(rig.root).isEmpty)
            #expect(!rig.app.exportAllRunning)
        }

        @Test
        func `a cancelled Export All says nothing was saved and keeps the previous archive`() async throws {
            let rig = try await populated()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let archive = rig.root.appendingPathComponent("keep.zip")
            #expect(await rig.app.exportAll(to: archive))
            let before = try Data(contentsOf: archive)
            let app = rig.app
            let task = Task { () -> Bool in
                withUnsafeCurrentTask { $0?.cancel() }
                return await app.exportAll(to: archive)
            }
            #expect(await !task.value)
            #expect(rig.app.exportAllOutcome == .cancelled)
            #expect(rig.app.exportAllMessage == nil, "a cancel is not announced as an error")
            #expect(try Data(contentsOf: archive) == before)
            #expect(try RoundTripKit.leftovers(rig.root).isEmpty)
            #expect(!rig.app.exportAllRunning)
        }

        @Test
        func `an empty draft is exported as the file it is and restores as a draft with the other tunnels`() async throws {
            let rig = try await populated()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            rig.app.openNewProfile()
            let editor = try #require(rig.app.editor)
            editor.draft.name = "Draft"
            try await editor.save(using: rig.app.saveEditor)
            #expect(rig.app.shell.profiles.count == 3)
            let archive = rig.root.appendingPathComponent("with-draft.zip")
            #expect(await rig.app.exportAll(to: archive))
            #expect(rig.app.exportAllOutcome == .archiveSaved(tunnels: 3, name: "with-draft.zip"))
            let fresh = try MacRig()
            defer { try? FileManager.default.removeItem(at: fresh.root) }
            fresh.app.importURLs([archive])
            let reviews = fresh.app.importReviews
            #expect(reviews.count == 3)
            let draft = try #require(reviews.first { $0.name == "Draft" })
            #expect(draft.canImport && draft.needsFinishing, "an unfinished draft comes back as a draft, not as a finished tunnel")
            await fresh.addAll()
            #expect(fresh.app.shell.profiles.map(\.name).sorted() == ["Draft", "Home", "Office"])
            #expect(fresh.app.shell.profiles.first { $0.name == "Draft" }?.isComplete == false)
        }

        @Test
        func `two archives that together hold more than 1024 tunnels list the second as not read`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let names = (0 ..< 600).map { "T\($0)" }
            for part in ["a.zip", "b.zip"] {
                try await MacTunnelArchive
                    .write(names: names, to: rig.root.appendingPathComponent(part)) { _ in try RoundTripKit.secret("x") }
            }
            rig.app.importURLs([rig.root.appendingPathComponent("a.zip"), rig.root.appendingPathComponent("b.zip")])
            #expect(rig.app.importReviews.count == 600)
            #expect(rig.app.importSession.skipped.map(\.name) == ["b.zip"])
            #expect(rig.app.importSession.skipped.map(\.reason) == [ImportCopy.overLimit])
        }

        @Test
        func `a tunnel with 1024 peers survives Export All and a fresh import`() async throws {
            let head = "[Interface]\nPrivateKey = \(RoundTripKit.key(1))\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\n"
            let peers = (0 ..< 1024).map {
                "[Peer]\nPublicKey = \(RoundTripKit.publicKey(2000 + $0))\nAllowedIPs = 10.78.\($0 / 250).\($0 % 250)/32\n"
            }.joined()
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([("Big.conf", head + peers)])
            #expect(rig.app.importReviews.first?.canImport == true)
            await rig.addAll()
            let archive = rig.root.appendingPathComponent("big.zip")
            #expect(await rig.app.exportAll(to: archive))
            let fresh = try MacRig()
            defer { try? FileManager.default.removeItem(at: fresh.root) }
            fresh.app.importURLs([archive])
            #expect(fresh.app.importReviews.first?.canImport == true, "the export of a full tunnel must be a file WGEX reads")
            await fresh.addAll()
            #expect(fresh.app.shell.profiles.first?.peers == rig.app.shell.profiles.first?.peers)
        }

        // MARK: Support output

        private static let secretsInPlay = [RoundTripKit.key(1), RoundTripKit.key(901), RoundTripKit.key(2), RoundTripKit.key(902)]

        @Test
        func `the support log never holds a configuration, however the text reaches it`() async throws {
            let rig = try await populated()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let exported = try await rig.exports()
            let planted = exported.values.joined(separator: "\n")
            for key in Self.secretsInPlay { #expect(planted.contains(key), "the test must plant the keys it looks for") }
            let scrubbed = MacLogRedaction.scrub(planted)
            for key in Self.secretsInPlay { #expect(!scrubbed.contains(key)) }
            let line = MacLogLine(date: Date(timeIntervalSince1970: 1_800_000_000), category: "import", message: planted)
            let log = MacActivityLog { _ in [line] }
            await log.refresh()
            for key in Self.secretsInPlay { #expect(!log.buffer.text.contains(key)) }
            let saved = rig.root.appendingPathComponent("support.log")
            try log.save(to: saved)
            let text = try String(contentsOf: saved, encoding: .utf8)
            for key in Self.secretsInPlay { #expect(!text.contains(key)) }
        }

        @Test
        func `every failure of import and export is reported with fixed words only`() async throws {
            let rig = try await populated()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let secretName = "Private Name \(RoundTripKit.key(5))"
            // An export that cannot be written.
            #expect(await !rig.app.exportAll(to: rig.root.appendingPathComponent("no/such/folder/\(secretName).zip")))
            let exportMessage = try #require(rig.app.exportAllMessage)
            // Imports that are refused: broken text, a corrupt archive, an oversized file, a missing file.
            let folder = rig.root.appendingPathComponent("bad")
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let corrupt = folder.appendingPathComponent("corrupt.zip")
            try Data("PK\u{3}\u{4}\(RoundTripKit.config(seed: 3))".utf8).write(to: corrupt)
            let big = folder.appendingPathComponent("big.conf")
            try Data(RoundTripKit.padded(RoundTripKit.config(seed: 4), toBytes: 262_145).utf8).write(to: big)
            let broken = folder.appendingPathComponent("broken.conf")
            try Data("[Interface]\nPrivateKey = \(RoundTripKit.key(6))\nAddress = nonsense\n".utf8).write(to: broken)
            rig.app.importURLs([corrupt, big, broken, folder.appendingPathComponent("missing.conf")])
            var messages = [exportMessage, rig.app.importErrorMessage ?? "", rig.app.shell.operationMessage ?? ""]
            messages += rig.app.importSession.skipped.map(\.reason)
            for review in rig.app.importReviews {
                messages += review.diagnostics.map(\.message) + [String(describing: review), "\(review.customMirror.children.count)"]
            }
            let forbidden = Self.secretsInPlay + [
                RoundTripKit.key(3),
                RoundTripKit.key(4),
                RoundTripKit.key(5),
                RoundTripKit.key(6),
                "nonsense",
                "192.0.2.",
                "10.77.",
            ]
            for message in messages {
                for item in forbidden { #expect(!message.contains(item), "\(message)") }
            }
            #expect(messages.filter { !$0.isEmpty }.count >= 4)
        }
    }
#endif
