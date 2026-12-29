// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

private struct WordingService: ServiceControlling {
    var state: AsyncStream<ServiceState> {
        AsyncStream { $0.yield(.requiresApproval); $0.finish() }
    }

    func register() async throws(ServiceError) { throw .hostGuard }
    func unregister() async throws(ServiceError) { throw .hostGuard }
    func openApproval() {}
}

/// #50: an accepted request is worded as a request, and usage explains the codes a script can meet.
private struct CLIWordingTests {
    @Test
    func `up says the start was requested and points at status, never claiming protection`() async throws {
        let (service, _, transport, client) = clientFixture()
        _ = try await client.connect()
        await transport.override(.started(Generation(rawValue: 1)), for: .startIntent)
        let cli = WGEXCLICore(client: client, service: WordingService(), catalog: .empty)
        let text = await cli.run(["up", service.id.uuidString])
        #expect(text.exitCode == 0)
        #expect(text.output.hasPrefix("start requested"))
        #expect(text.output.contains("wgex status"))
        #expect(text.output.contains("not verified"))
        #expect(!text.output.lowercased().contains("protected"))
        // Scripts keep the established JSON result.
        #expect(await cli.run(["up", service.id.uuidString, "--json"]) == CLIResult(exitCode: 0, output: "{\"result\":\"started\"}\n"))
        await client.disconnect()
    }

    @Test
    func `usage explains exit codes 12 and 18 with a next step and keeps its code and JSON`() async throws {
        let (_, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: WordingService(), catalog: .empty)
        let usage = await cli.run([])
        #expect(usage.exitCode == 2)
        let lines = usage.output.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        let index12 = try #require(lines.firstIndex(where: { $0.hasPrefix("12 ") }))
        let index18 = try #require(lines.firstIndex(where: { $0.hasPrefix("18 ") }))
        #expect(lines[index12].contains("unknown"))
        #expect(lines[index18].contains("incomplete"))
        // The hint for 12 may share its line; the one for 18 is the line after it.
        let after12 = lines.dropFirst(index12 + 1).first
        #expect(lines[index12].contains("wgex status") || after12?.contains("wgex status") == true)
        let after18 = try #require(lines.dropFirst(index18 + 1).first)
        #expect(after18.contains("wgex down"))
        #expect(await cli.run(["--json"]) == CLIResult(exitCode: 2, output: "{\"error\":\"usage\"}\n"))
        await client.disconnect()
    }

    @Test
    func `status explains that a trial deadline counts awake time`() async {
        let (service, _, _, client) = clientFixture()
        var status = TunnelStatus.idle
        status.cutover = .armed(deadline: Date(timeIntervalSince1970: 1_700_000_600))
        await service.setStatus(status)
        let result = await WGEXCLICore(client: client, service: WordingService(), catalog: .empty).run(["status"])
        #expect(result.output.contains("confirm by 2023-11-14T22:23:20Z (awake time; sleep pauses the timer)"))
        await client.disconnect()
    }
}
