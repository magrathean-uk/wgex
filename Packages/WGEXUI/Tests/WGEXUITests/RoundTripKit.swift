// SPDX-License-Identifier: MIT

#if os(macOS)
    import CryptoKit
    import Foundation
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// Synthetic inputs for the #13 round-trip suites. Every key is derived from a fixed seed byte, so nothing here is
    /// a real key and every run builds the same text. Addresses use documentation ranges only.
    package nonisolated enum RoundTripKit {
        package static func key(_ seed: Int) -> String {
            Data(SHA256.hash(data: Data("wgex-b7-synthetic-\(seed)".utf8))).base64EncodedString()
        }

        package static func publicKey(_ seed: Int) -> String {
            let secret = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(base64Encoded: key(seed)) ?? Data())
            return (secret?.publicKey.rawRepresentation ?? Data()).base64EncodedString()
        }

        /// A complete tunnel. `peers` peers get distinct public keys; the first also carries a preshared key.
        package static func config(
            seed: Int, peers: Int = 1, dns: Int = 1, extra: String = "", comment: String = "# synthetic fixture, not a real key",
        ) -> String {
            var text = "\(comment)\n[Interface]\nPrivateKey = \(key(seed))\nAddress = 10.77.\(seed % 250).2/32\n"
            if dns > 0 {
                text += "DNS = " + (0 ..< dns).map { "10.77.\(seed % 250).\(10 + $0 % 200)" }.joined(separator: ", ") + "\n"
            }
            text += extra
            for index in 0 ..< peers {
                text += "\n[Peer]\nPublicKey = \(publicKey(10000 + seed * 2000 + index))\n"
                if index == 0 { text += "PresharedKey = \(key(900 + seed))\n" }
                text += "AllowedIPs = 10.78.\(index / 250).\(index % 250)/32\nEndpoint = 192.0.2.\(1 + index % 200):51820\n"
                if index == 0 { text += "PersistentKeepalive = 25\n" }
            }
            return text
        }

        /// The configuration padded with comment and blank lines to exactly `bytes` UTF-8 bytes (fewer than 4,096 lines).
        package static func padded(_ text: String, toBytes bytes: Int) -> String {
            var result = text
            let missing = bytes - result.utf8.count
            guard missing > 0 else { return result }
            let line = "#" + String(repeating: "x", count: 4094) + "\n"
            result += String(repeating: line, count: missing / 4096)
            switch missing % 4096 {
            case 0: break
            case 1: result += "\n"
            case let rest: result += "#" + String(repeating: "x", count: rest - 2) + "\n"
            }
            return result
        }

        package static func secret(_ text: String) throws -> SecretText {
            var data = Data(text.utf8)
            return try SecretText(bytes: SecretBytes(wiping: &data))
        }

        package static func string(_ text: borrowing SecretText) -> String {
            text.bytes.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        }

        package static func scratch() throws -> URL {
            let url = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-b7-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
            return url
        }

        package static func leftovers(_ folder: URL) throws -> [String] {
            try FileManager.default.contentsOfDirectory(atPath: folder.path).filter { $0.hasPrefix(".wgex-") }
        }

        package static var officialExport: URL {
            EditorFixtures.root.appendingPathComponent("wireguard-export/wireguard-export.zip")
        }
    }

    /// Both platforms' archive writers behind one shape, so every check runs against each.
    package nonisolated struct ArchiveWriterUnderTest: Sendable, CustomStringConvertible {
        package let description: String
        package let entryNames: @Sendable ([String]) -> [String]
        package let maximumEntries: Int
        package let maximumEntryBytes: Int
        package let write: @Sendable ([String], URL, Int?, @Sendable (Int) async throws -> SecretText) async throws -> URL

        package static let mac = ArchiveWriterUnderTest(
            description: "Mac", entryNames: { MacTunnelArchive.entryNames(for: $0) },
            maximumEntries: MacTunnelArchive.maximumEntries, maximumEntryBytes: MacTunnelArchive.maximumEntryBytes,
        ) { names, url, limit, text in
            try await MacTunnelArchive.write(names: names, to: url, byteLimit: limit ?? MacTunnelArchive.maximumBytes, text: text)
        }

        package static let ios = ArchiveWriterUnderTest(
            description: "iOS", entryNames: { IOSTunnelArchive.entryNames(for: $0) },
            maximumEntries: IOSTunnelArchive.maximumEntries, maximumEntryBytes: IOSTunnelArchive.maximumEntryBytes,
        ) { names, url, limit, text in
            try await IOSTunnelArchive.write(names: names, to: url, byteLimit: limit ?? IOSTunnelArchive.maximumBytes, text: text)
        }

        package static let both = [mac, ios]
    }

    /// One Mac app instance over a container and a secret store. Reusing both is a restart; fresh ones are a new Mac.
    @MainActor
    package struct MacRig {
        package let root: URL
        package let secrets: InMemorySecretStore
        package let backend = FakeTunnelBackend()
        package let app: MacAppModel

        package init(root: URL? = nil, secrets: InMemorySecretStore = InMemorySecretStore()) throws {
            let root = try root ?? RoundTripKit.scratch()
            self.root = root; self.secrets = secrets
            let persistence = MacPersistence(container: root, simulated: true)
            let service = FakeServiceController(initial: .enabled)
            let shell = MacShellModel(
                dependencies: MacShellDependencies(backend: backend, service: service, simulated: true), status: .idle,
            )
            let repository = MacProfileRepository(container: root, store: persistence.store, secrets: secrets)
            app = MacAppModel(composition: MacAppComposition(
                persistence: persistence, secretStore: secrets, daemon: nil, shell: shell, repository: repository, fakeService: service,
            ), preferencesLoader: nil, applyDockPolicy: { _ in })
        }

        /// Writes `files` into a new folder and submits them together, as a drop or the file panel would.
        @discardableResult
        package func importFiles(_ files: [(String, String)], folder: String = "in") throws -> [URL] {
            let directory = root.appendingPathComponent(folder, isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let urls = try files.map { name, text in
                let url = directory.appendingPathComponent(name)
                try Data(text.utf8).write(to: url)
                return url
            }
            app.importURLs(urls)
            return urls
        }

        /// What Add All saves for the reviews as they stand, and waits for it.
        package func addAll(only selected: [ImportReviewModel]? = nil) async {
            await app.confirmAllImports(only: selected)?.value
        }

        /// The text each saved tunnel exports as, by name, through the single-tunnel export path.
        package func exports() async throws -> [String: String] {
            var result: [String: String] = [:]
            for profile in app.shell.profiles {
                let model = try await ExportModel(profile: profile, secrets: app.storedSecrets(profile))
                model.request(.file); model.confirm()
                result[profile.name] = try RoundTripKit.string(model.confirmedFileText())
            }
            return result
        }
    }
#endif
