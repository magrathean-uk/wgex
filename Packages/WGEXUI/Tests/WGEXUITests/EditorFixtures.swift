// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

package nonisolated enum EditorFixtures {
    package static var root: URL {
        var url = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while url.path != "/" {
            let candidate = url.appendingPathComponent("Tests/Fixtures")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return candidate
            }
            url.deleteLastPathComponent()
        }
        return url.appendingPathComponent("missing-fixtures")
    }

    package static func bytes(_ name: String = "ipv6-dual-stack") throws -> [UInt8] {
        try Array(Data(contentsOf: root.appendingPathComponent("conf/\(name).conf")))
    }

    package static func parsed(_ name: String = "ipv6-dual-stack") throws -> ParsedConfiguration {
        var input = try bytes(name)
        return try parseWgQuick(&input, name: "Home")
    }

    package static func profile() throws -> TunnelProfile {
        let parsed = try parsed()
        return parsed.profile
    }

    /// The fixture keys in Base64, as they stand in a configuration.
    package static func keys() throws -> [String] {
        try ["client1", "client2", "server", "psk1"].compactMap { name -> String? in
            let file = try Data(contentsOf: root.appendingPathComponent("keys/\(name).key"))
            return file.split(separator: 10).first { !$0.isEmpty && $0.first != 35 }
                .map { String(decoding: $0.filter { $0 != 13 }, as: UTF8.self) }
        }
    }

    /// The bytes to search a file for: the text as written and as JSONEncoder writes it, with `\/` for a slash.
    package static func storedForms(_ text: String) -> [Data] {
        [text, text.replacingOccurrences(of: "/", with: "\\/")].map { Data($0.utf8) }
    }

    /// Whether the text holds a fixture key, or one of `others`, in one of its stored forms.
    package static func containsSecret(_ text: String, others: [String] = []) throws -> Bool {
        let data = Data(text.utf8)
        return try (keys() + others).flatMap(storedForms).contains { data.range(of: $0) != nil }
    }
}
