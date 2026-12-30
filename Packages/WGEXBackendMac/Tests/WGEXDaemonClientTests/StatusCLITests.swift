// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

private struct StatusCLIService: ServiceControlling {
    var state: AsyncStream<ServiceState> {
        AsyncStream { $0.finish() }
    }

    func register() async throws(ServiceError) {}
    func unregister() async throws(ServiceError) {}
    func openApproval() {}
}

/// A CLI whose daemon answers `statusTelemetry` with the given uninstall progress (M05-T14).
private func statusRig(uninstall: UninstallProgress?) async -> (WGEXCLICore, DaemonClient) {
    let (_, _, transport, client) = clientFixture()
    var telemetry = StatusTelemetry(status: .idle)
    telemetry.uninstall = uninstall
    await transport.override(.statusTelemetry(telemetry), for: .status)
    return (WGEXCLICore(client: client, service: StatusCLIService(), catalog: .empty), client)
}

private func jsonFields(_ result: CLIResult) throws -> [String: Any] {
    try #require(JSONSerialization.jsonObject(with: Data(result.output.utf8)) as? [String: Any])
}

private let removalHint = "open WGEX to finish removing the background service and login item"

/// M05-T14: `wgex status` reports the uninstall the daemon holds.
@Suite(.timeLimit(.minutes(1)))
private struct StatusCLITests {
    @Test
    func `a completed keep uninstall is in the JSON and the text`() async throws {
        let (cli, client) = await statusRig(uninstall: .init(completed: true, purgeState: false, pendingStep: nil))
        let result = await cli.run(["status", "--json"])
        let uninstall = try #require(jsonFields(result)["uninstall"] as? [String: Any])
        #expect(result.exitCode == 0)
        #expect(uninstall["completed"] as? Bool == true)
        #expect(uninstall["purgeState"] as? Bool == false)
        #expect(uninstall["pendingStep"] is NSNull)
        #expect(await cli.run(["status"]) == CLIResult(
            exitCode: 0,
            output: "idle (unprotected)\nstatus: Inactive\nnext: Connect (wgex up <profile-id>)\nuninstall: completed; the service is uninstalled; \(removalHint)\n",
        ))
        await client.disconnect()
    }

    @Test
    func `a reinstalled daemon points to setup`() async throws {
        let (cli, client) = await statusRig(uninstall: .init(completed: true, purgeState: false, pendingStep: nil, relaunched: true))
        let uninstall = try #require(await jsonFields(cli.run(["status", "--json"]))["uninstall"] as? [String: Any])
        #expect(uninstall["relaunched"] as? Bool == true)
        #expect(await cli.run(["status"])
            .output ==
            "idle (unprotected)\nstatus: Inactive\nnext: Connect (wgex up <profile-id>)\nservice reinstalled; open WGEX to finish setting up\n")
        await client.disconnect()
    }

    @Test
    func `a completed purge uninstall says purge`() async throws {
        let (cli, client) = await statusRig(uninstall: .init(completed: true, purgeState: true, pendingStep: nil))
        let json = await cli.run(["status", "--json"])
        let uninstall = try #require(jsonFields(json)["uninstall"] as? [String: Any])
        #expect(uninstall["completed"] as? Bool == true)
        #expect(uninstall["purgeState"] as? Bool == true)
        #expect(await cli.run(["status"]).output
            ==
            "idle (unprotected)\nstatus: Inactive\nnext: Connect (wgex up <profile-id>)\nuninstall: completed (purge); the service is uninstalled; \(removalHint)\n")
        await client.disconnect()
    }

    @Test
    func `an uninstall in progress names the step still owed`() async throws {
        let (cli, client) = await statusRig(uninstall: .init(completed: false, purgeState: false, pendingStep: .removeRoutes))
        let json = await cli.run(["status", "--json"])
        let uninstall = try #require(jsonFields(json)["uninstall"] as? [String: Any])
        #expect(uninstall["completed"] as? Bool == false)
        #expect(uninstall["pendingStep"] as? String == "removeRoutes")
        let text = await cli.run(["status"])
        #expect(text.exitCode == 0)
        #expect(text.output == """
        idle (unprotected)
        status: Inactive
        next: Connect (wgex up <profile-id>)
        uninstall: in progress; step removeRoutes pending; run wgex uninstall again to resume

        """)
        await client.disconnect()
    }

    @Test
    func `no uninstall leaves the text unchanged and the JSON field null`() async throws {
        let (cli, client) = await statusRig(uninstall: nil)
        let json = await cli.run(["status", "--json"])
        #expect(try jsonFields(json)["uninstall"] is NSNull)
        #expect(await cli.run(["status"]) == CLIResult(
            exitCode: 0,
            output: "idle (unprotected)\nstatus: Inactive\nnext: Connect (wgex up <profile-id>)\n",
        ))
        await client.disconnect()
    }

    @Test
    func `stop and cutover status keep the uninstall field`() async throws {
        let (cli, client) = await statusRig(uninstall: .init(completed: true, purgeState: true, pendingStep: nil))
        let cutover = await cli.run(["cutover", "status", "--json"])
        let down = await cli.run(["down", "--json"])
        #expect(down.exitCode == 0)
        #expect(try jsonFields(down)["result"] as? String == "stopped")
        for result in [cutover, down] {
            let uninstall = try #require(jsonFields(result)["uninstall"] as? [String: Any])
            #expect(uninstall["completed"] as? Bool == true)
            #expect(uninstall["purgeState"] as? Bool == true)
        }
        await client.disconnect()
    }
}

/// `wgex status` reports exclusions from the same daemon fields the app's Exclusions list reads.
@Suite(.timeLimit(.minutes(1)))
private struct StatusExclusionCLITests {
    @Test
    func `the JSON and the text carry not applied, held and unresolved exclusions`() async throws {
        let (_, _, transport, client) = clientFixture()
        var status = TunnelStatus.idle
        status.unsupportedExclusionPorts = ["tcp/8080"]
        status.forceAllIgnoredExclusions = ["192.0.2.0/24"]
        status.unsupportedIPv6ExclusionPorts = ["udp/53"]
        status.unresolvedExclusions = ["host.example"]
        status.localNetworkOverlaps = ["192.168.1.0/24"]
        status.resolvedExclusions = [ExclusionResolution(name: "printer.example", addresses: ["198.51.100.7"], source: .tunnel)]
        await transport.override(.statusTelemetry(StatusTelemetry(status: status)), for: .status)
        let cli = WGEXCLICore(client: client, service: StatusCLIService(), catalog: .empty)
        let fields = await cli.run(["status", "--json"])
        #expect(try jsonFields(fields)["localNetworkOverlaps"] as? [String] == ["192.168.1.0/24"])
        let exclusions = try #require(jsonFields(fields)["exclusions"] as? [String: Any])
        #expect(Set(exclusions["notApplied"] as? [String] ?? []) == ["192.0.2.0/24", "tcp/8080"])
        #expect(exclusions["heldToIPv4"] as? [String] == ["udp/53"])
        #expect(exclusions["unresolved"] as? [String] == ["host.example"])
        let resolved = try #require((exclusions["resolved"] as? [[String: Any]])?.first)
        #expect(resolved["name"] as? String == "printer.example" && resolved["addresses"] as? [String] == ["198.51.100.7"])
        #expect(resolved["resolvedBy"] as? String == "tunnel")
        let text = await cli.run(["status"]).output
        #expect(text.contains("exclusions held to IPv4: udp/53\n"))
        #expect(text.contains("exclusions not resolved, stays in the tunnel: host.example\n"))
        #expect(text.contains("left out, also used by this network: 192.168.1.0/24\n"))
        #expect(text.contains("exclusion printer.example: 198.51.100.7 (looked up through the tunnel)\n"))
        await client.disconnect()
    }

    @Test
    func `a clean status has empty exclusion lists and no exclusion text`() async throws {
        let (cli, client) = await statusRig(uninstall: nil)
        let exclusions = try #require(await jsonFields(cli.run(["status", "--json"]))["exclusions"] as? [String: [Any]])
        #expect(exclusions.values.allSatisfy(\.isEmpty) && exclusions.count == 4)
        #expect(await !cli.run(["status"]).output.contains("exclusions"))
        await client.disconnect()
    }
}
