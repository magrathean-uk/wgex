// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// A tunnel that is imported and later exported comes back as the file it was: unedited, byte for byte (the keys put back);
    /// edited, the same file with the edits in place. Through the real save, a relaunch and both platforms' archive writers.
    @MainActor
    @Suite("Import fidelity", .timeLimit(.minutes(2)))
    private struct RoundTripOriginalTests {
        private static func corpus(_ path: String) -> URL {
            EditorFixtures.root.appendingPathComponent("roundtrip/\(path)")
        }

        private static let valid = ["wgex-comments-multi-peer", "legacy-settings", "same-key-a", "same-key-b"]
            .map { corpus("conf/\($0).conf") }

        private enum Platform: String, CaseIterable, CustomStringConvertible {
            case mac, ios
            var description: String { rawValue }

            func export(_ rig: MacRig, to url: URL) async throws {
                switch self {
                case .mac:
                    let done = await rig.app.exportAll(to: url)
                    #expect(done)
                case .ios:
                    let profiles = rig.app.shell.profiles
                    try await IOSTunnelArchive.write(names: profiles.map(\.name), to: url) { index in
                        let model = try await ExportModel(profile: profiles[index], secrets: rig.app.storedSecrets(profiles[index]))
                        model.request(.file); model.confirm()
                        return try model.confirmedFileText()
                    }
                }
            }
        }

        /// What each file of the corpus says, by the name its tunnel gets (the broken entry of the archive is not a tunnel).
        private static func sources() throws -> [String: [UInt8]] {
            var result: [String: [UInt8]] = [:]
            for url in valid {
                result[url.deletingPathExtension().lastPathComponent] = try Array(Data(contentsOf: url))
            }
            for (name, bytes) in try ZipArchiveReader.archive(Data(contentsOf: corpus("archives/mixed.zip"))) where name != "broken" {
                result[name] = bytes
            }
            return result
        }

        private func imported() async throws -> MacRig {
            let rig = try MacRig()
            rig.app.importURLs(Self.valid + [Self.corpus("archives/mixed.zip")])
            for review in rig.app.importReviews where review.showsIPv6PolicyChoice { review.ipv6Policy = .blockOutside }
            await rig.addAll()
            return rig
        }

        @Test(arguments: Platform.allCases)
        private func `import, save, relaunch and export give every unedited tunnel back byte for byte`(_ platform: Platform) async throws {
            let first = try await imported()
            defer { try? FileManager.default.removeItem(at: first.root) }
            let expected = try Self.sources()
            #expect(first.app.shell.profiles.count == expected.count)
            // A new app over the same container and keys: what comes back is what was stored, not what was in memory.
            let second = try MacRig(root: first.root, secrets: first.secrets)
            await second.app.start()
            defer { second.app.stopObserving() }
            #expect(second.app.shell.profiles.count == expected.count)
            let archive = second.root.appendingPathComponent("\(platform).zip")
            try await platform.export(second, to: archive)
            let entries = try ZipArchiveReader.archive(Data(contentsOf: archive))
            // By content, not name: the case-only twin of a name is saved as "home 2".
            let order: ([UInt8], [UInt8]) -> Bool = { $0.lexicographicallyPrecedes($1) }
            let wanted = expected.values.sorted(by: order)
            #expect(entries.map(\.1).sorted(by: order) == wanted, "an archive entry came back changed")
            #expect(try await second.exports().values.map { Array($0.utf8) }.sorted(by: order) == wanted)
        }

        @Test
        func `a stored document carries the redacted original and never any key`() async throws {
            let rig = try await imported()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            var keys: [String] = []
            for bytes in try Self.sources().values {
                let text = String(decoding: bytes, as: UTF8.self)
                for line in text.split(whereSeparator: \.isNewline) {
                    let parts = line.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                    if parts.count == 2, ["privatekey", "presharedkey"].contains(parts[0].lowercased()) { keys.append(parts[1]) }
                }
            }
            #expect(keys.count >= 8)
            var needles: [Data] = []
            for key in keys {
                let raw = try #require(Data(base64Encoded: key))
                needles.append(Data(key.utf8))
                needles.append(Data(raw.map { String(format: "%02x", $0) }.joined().utf8))
                needles.append(Data(
                    key.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
                        .replacingOccurrences(of: "=", with: "").utf8,
                ))
            }
            var scanned = 0, keptOriginals = 0
            for path in try FileManager.default.subpathsOfDirectory(atPath: rig.root.path) {
                let url = rig.root.appendingPathComponent(path)
                var isDirectory: ObjCBool = false
                guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), !isDirectory.boolValue else { continue }
                let data = try Data(contentsOf: url)
                scanned += 1
                for needle in needles {
                    #expect(data.range(of: needle) == nil, "key material in \(url.lastPathComponent)")
                }
                if data.range(of: Data("\"original\"".utf8)) != nil { keptOriginals += 1 }
            }
            #expect(scanned >= 7 && keptOriginals == 7, "\(scanned) files, \(keptOriginals) with an original")
        }

        @Test
        func `an edited tunnel exports its original with the edits in place, after a relaunch`() async throws {
            let source = Self.corpus("conf/wgex-comments-multi-peer.conf")
            let text = try String(contentsOf: source, encoding: .utf8)
            let first = try MacRig()
            defer { try? FileManager.default.removeItem(at: first.root) }
            first.app.importURLs([source])
            await first.addAll()
            let second = try MacRig(root: first.root, secrets: first.secrets)
            await second.app.start()
            defer { second.app.stopObserving() }
            let profile = try #require(second.app.shell.profiles.first)
            let editor = try await ProfileEditorModel(profile: profile, secrets: second.app.storedSecrets(profile))
            editor.draft.mtu = "1400"
            editor.draft.peers[1].keepalive = "30"
            editor.rotatePresharedKey(peerID: editor.draft.peers[0].id)
            try await editor.save(using: second.app.saveEditor)
            let third = try MacRig(root: first.root, secrets: first.secrets)
            await third.app.start()
            defer { third.app.stopObserving() }
            let saved = try #require(third.app.shell.profiles.first)
            let model = try await ExportModel(profile: saved, secrets: third.app.storedSecrets(saved))
            #expect(model.fidelity == .originalWithEdits && model.originalLinesNotice == nil)
            model.request(.file); model.confirm()
            let exported = try RoundTripKit.string(model.confirmedFileText())
            // The preshared key is new; everything else is the file, with the two edits where the values were.
            let line = try #require(exported.split(separator: "\n").first { $0.hasPrefix("PresharedKey = ") })
            let before = try #require(text.split(separator: "\n").first { $0.hasPrefix("PresharedKey = ") })
            #expect(line != before)
            let expected = text
                .replacingOccurrences(of: "MTU = 1380", with: "MTU = 1400")
                .replacingOccurrences(of: "Endpoint = 192.0.2.2:51820\n", with: "Endpoint = 192.0.2.2:51820\nPersistentKeepalive = 30\n")
            #expect(exported.replacingOccurrences(of: line, with: before) == expected)
        }

        @Test
        func `a tunnel stored before originals were kept still exports, as normalised text without a warning`() async throws {
            let rig = try await imported()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            var profile = try #require(rig.app.shell.profiles.first)
            profile.original = nil
            let model = try await ExportModel(profile: profile, secrets: rig.app.storedSecrets(profile))
            #expect(model.fidelity == .normalised && model.originalLinesNotice == nil)
            model.request(.file); model.confirm()
            #expect(try RoundTripKit.string(model.confirmedFileText()).hasPrefix("[Interface]\nPrivateKey = "))
        }

        @Test
        func `a key-shaped token in a comment is never stored, and comes back redacted`() async throws {
            let source = Self.corpus("conf/key-shaped-comment.conf")
            let text = try String(contentsOf: source, encoding: .utf8)
            let tokens = text.split(separator: "\n").filter { $0.hasPrefix("# retired") || $0.hasPrefix("# old server") }
                .compactMap { $0.split(separator: ": ", maxSplits: 1).last?.split(separator: " ").first.map(String.init) }
            #expect(tokens.count == 2 && tokens.allSatisfy { $0.count == 44 })
            let first = try MacRig()
            defer { try? FileManager.default.removeItem(at: first.root) }
            first.app.importURLs([source])
            await first.addAll()
            for path in try FileManager.default.subpathsOfDirectory(atPath: first.root.path) {
                let url = first.root.appendingPathComponent(path)
                guard let data = try? Data(contentsOf: url) else { continue }
                for token in tokens { #expect(data.range(of: Data(token.utf8)) == nil, "\(token.prefix(4))… in \(url.lastPathComponent)") }
            }
            let second = try MacRig(root: first.root, secrets: first.secrets)
            await second.app.start()
            defer { second.app.stopObserving() }
            let profile = try #require(second.app.shell.profiles.first)
            let model = try await ExportModel(profile: profile, secrets: second.app.storedSecrets(profile))
            #expect(model.fidelity == .original)
            model.request(.file); model.confirm()
            let exported = try RoundTripKit.string(model.confirmedFileText())
            #expect(exported == tokens.reduce(text) { $0.replacingOccurrences(of: $1, with: "$WGEX_REDACTED$") })
        }

        @Test
        func `after Edit as Text the export is the text that was saved, and says what it keeps that the tunnel does not use`() async throws {
            let source = Self.corpus("conf/legacy-settings.conf")
            let text = try String(contentsOf: source, encoding: .utf8)
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            rig.app.importURLs([source])
            await rig.addAll()
            let profile = try #require(rig.app.shell.profiles.first)
            let before = try await ExportModel(profile: profile, secrets: rig.app.storedSecrets(profile))
            #expect(before.unusedLinesNotice == ExportCopy.unusedLinesKept(2)) // FwMark and SaveConfig
            // The tunnel page shows the same note before any key is read.
            #expect(ExportModel.notices(for: [profile]) == [ExportCopy.unusedLinesKept(2)])
            // Edit as Text shows neither line; saving the text drops them from what is kept and exported.
            let editor = try await ProfileEditorModel(profile: profile, secrets: rig.app.storedSecrets(profile))
            var shown = try editor.configurationTextForEditing()
            #expect(!shown.contains("FwMark") && !shown.contains("SaveConfig"))
            shown = shown.replacingOccurrences(of: "DNS = 10.77.0.1", with: "DNS = 10.77.0.9")
            var bytes = Array(shown.utf8)
            try editor.applyConfigurationText(&bytes)
            try await editor.save(using: rig.app.saveEditor)
            let second = try MacRig(root: rig.root, secrets: rig.secrets)
            await second.app.start()
            defer { second.app.stopObserving() }
            let saved = try #require(second.app.shell.profiles.first)
            let model = try await ExportModel(profile: saved, secrets: second.app.storedSecrets(saved))
            #expect(model.unusedLinesNotice == nil)
            model.request(.file); model.confirm()
            let exported = try RoundTripKit.string(model.confirmedFileText())
            #expect(!exported.contains("FwMark") && !exported.contains("SaveConfig") && !exported.contains("$WGEX_SECRET:"))
            #expect(exported.contains("DNS = 10.77.0.9"))
            let privateLine = try #require(text.split(separator: "\n").first { $0.hasPrefix("PrivateKey = ") })
            #expect(exported.contains(privateLine), "the key comes back on its key line")
        }

        @Test
        func `a long list of files not read shows fifty and then one line for the rest`() {
            let names = (1 ... 1023).map { "file\($0).txt" }
            let rows = ImportSkipped.listing(names, archive: "x.zip", reason: ImportCopy.notAConfFile)
            #expect(rows.count == ImportSkipped.maximumListed + 1 && ImportSkipped.maximumListed == 50)
            #expect(rows[0].line == "x.zip › file1.txt: \(ImportCopy.notAConfFile)")
            #expect(rows.last?.line == "and 973 more")
            #expect(ImportSkipped.listing(Array(names.prefix(50)), archive: nil, reason: "r").count == 50)
        }

        @Test
        func `an archive names every file it did not import`() throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            rig.app.importURLs([Self.corpus("archives/mixed.zip")])
            // notes.txt is the one file that is not a tunnel; the folder and the Finder metadata are not files of the user's.
            #expect(rig.app.importSession.skipped.map(\.name) == ["mixed.zip › notes.txt"])
            #expect(rig.app.importSession.skipped.map(\.reason) == [ImportCopy.notAConfFile])
            // Every .conf has a review, the broken one included, so nothing in the archive is silent.
            #expect(rig.app.importReviews.map(\.name) == ["Home", "Office", "home", "broken"])
        }
    }
#endif
