// SPDX-License-Identifier: MIT
import Foundation
import Testing
@testable import WGEXDaemonCore

/// The HEAD probe's reading of the response, fed the way a TCP stream may cut it.
@Suite(.timeLimit(.minutes(1)))
private struct SelfTestStatusLineTests {
    private static let line = Array("HTTP/1.1 204 No Content\r\n".utf8)

    /// Delivers `pieces` in order, then ends the stream.
    private static func reads(_ pieces: [[UInt8]]) async -> Bool {
        var remaining = pieces[...]
        return await SystemSelfTestProbes.readStatusLine { _ in remaining.popFirst().map { Data($0) } }
    }

    @Test func `a status line passes whole, byte by byte and cut at every point`() async {
        #expect(await Self.reads([Self.line]))
        #expect(await Self.reads(Self.line.map { [$0] }))
        for cut in 1 ..< Self.line.count {
            #expect(await Self.reads([Array(Self.line[..<cut]), Array(Self.line[cut...])]), "cut after \(cut) bytes")
        }
    }

    @Test(arguments: ["HTTP/1.1 503 Service Unavailable\r\n", "HTTP/1.0 302\r\n"])
    func `any status code passes`(_ text: String) async {
        #expect(await Self.reads([Array(text.utf8)]))
    }

    @Test(arguments: [
        "HTTP/", "HTTP/1.1 204 No Content", "HTTP/\r\n", "HTTP/1.1 20\r\n", "HTTP/1.1 2040\r\n", "SSH-2.0-example\r\n",
    ])
    func `a cut off or invalid first line fails`(_ text: String) async {
        #expect(await !Self.reads([Array(text.utf8)]))
    }

    @Test func `a line past the size limit fails`() async {
        let long = Array("HTTP/1.1 200 \(String(repeating: "a", count: 600))\r\n".utf8)
        #expect(await !Self.reads(stride(from: 0, to: long.count, by: 100).map { Array(long[$0 ..< min($0 + 100, long.count)]) }))
    }

    @Test func `cancellation between pieces ends the read without asking for more`() async {
        let (answered, asked) = await Task {
            var asked = 0
            let answered = await SystemSelfTestProbes.readStatusLine { _ in
                asked += 1
                withUnsafeCurrentTask { $0?.cancel() }
                return Data("HTTP/".utf8)
            }
            return (answered, asked)
        }.value
        #expect(!answered)
        #expect(asked == 1)
    }
}
