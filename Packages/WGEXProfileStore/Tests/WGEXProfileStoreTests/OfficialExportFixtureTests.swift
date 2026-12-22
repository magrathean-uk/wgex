// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXProfileStore

/// Tests/Fixtures/wireguard-export/wireguard-export.zip mimics the official app's export (docs/design/migration.md §5).
private struct OfficialExportFixtureTests {
    private static func fixture() throws -> Data {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0 ..< 5 { url.deleteLastPathComponent() }
        return try Data(contentsOf: url.appendingPathComponent("Tests/Fixtures/wireguard-export/wireguard-export.zip"))
    }

    @Test
    func `official layout imports: flat, deflated, one conf per tunnel, names without extension`() throws {
        let entries = try ZipArchiveReader.archive(Self.fixture())
        #expect(entries.map(\.0) == ["home-full", "office split 2", "office split 10"])
    }

    @Test
    func `every exported tunnel parses with the standard parser`() throws {
        var count = 0
        try ZipArchiveReader.scan(Self.fixture()) { name, bytes in
            let parsed = try parseWgQuick(&bytes, name: name)
            // A v4-only full tunnel (an ordinary official-app export) is not asked about IPv6: it blocks it and says so.
            let errors = parsed.diagnostics.filter { $0.severity == .error }.map(\.code)
            #expect(errors.isEmpty, "\(name): \(errors)")
            #expect(parsed.diagnostics.contains { $0.code == .ipv6BlockedIPv4Only } == (name == "home-full"))
            count += 1
        }
        #expect(count == 3)
    }

    @Test
    func `the archive uses the official writer's header shape`() throws {
        let data = try Self.fixture()
        func u16(_ at: Int) -> Int { Int(data[at]) | Int(data[at + 1]) << 8 }
        #expect(data.starts(with: [0x50, 0x4B, 0x03, 0x04]))
        #expect(u16(6) == 0) // flags: names not flagged UTF-8, no data descriptor
        #expect(u16(8) == 8) // deflate
        #expect(u16(10) == 0 && u16(12) == 0) // DOS time and date are zero
    }
}
