// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

/// A script author finds every exit code the tool can return in `docs/command-line.md` and in the usage text.
private struct CLIExitCodeDocsTests {
    /// Exit codes the command line adds itself, beside the service's failure catalogue (usage, a store that cannot be
    /// read, the tunnel and file commands).
    private static let ownCodes: Set<Int32> = [2, 16, 21, 22, 23, 24, 25]

    @Test
    func `every catalogue exit code and error name is in the doc table and the usage text`() async throws {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0 ..< 5 {
            root.deleteLastPathComponent()
        }
        let doc = try String(contentsOf: root.appendingPathComponent("docs/command-line.md"), encoding: .utf8)
        let table = doc.components(separatedBy: "## Exit codes").last ?? ""
        let (_, _, _, client) = clientFixture()
        let usage = await WGEXCLICore(client: client, service: UsageService(), catalog: .empty).run([]).output
        await client.disconnect()

        let rows = DaemonFailure.catalog.values
        let codes = Set(rows.map(\.cliExitCode)).union(Self.ownCodes).union([0])
        for code in codes.sorted() {
            #expect(table.contains("\n| \(code) |"), "exit \(code) is missing from the exit code table in docs/command-line.md")
            if code != 0 {
                let line = try Regex("(?m)(^ +|; )\(code) ")
                #expect(usage.contains(line), "exit \(code) is missing from the usage text")
            }
        }
        for name in Set(rows.map(\.cliName)).sorted() {
            #expect(table.contains("`\(name)`"), "error name \(name) is missing from the exit code table")
            #expect(usage.contains(name), "error name \(name) is missing from the usage text")
        }
    }
}

private struct UsageService: ServiceControlling {
    var state: AsyncStream<ServiceState> {
        AsyncStream { $0.yield(.requiresApproval); $0.finish() }
    }

    func register() async throws(ServiceError) { throw .hostGuard }
    func unregister() async throws(ServiceError) { throw .hostGuard }
    func openApproval() {}
}
