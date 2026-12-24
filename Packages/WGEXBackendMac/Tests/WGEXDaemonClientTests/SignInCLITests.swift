// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol

private struct IdleService: ServiceControlling {
    var state: AsyncStream<ServiceState> {
        AsyncStream { $0.finish() }
    }

    func register() async throws(ServiceError) {
        throw .hostGuard
    }

    func unregister() async throws(ServiceError) {
        throw .hostGuard
    }

    func openApproval() {}
}

/// `wgex signin status|extend|end` against the fake service, which keeps the service's rule: one extension of an open window.
@Suite(.timeLimit(.minutes(1)))
private struct SignInCLITests {
    private func openWindow(_ service: ClientService, extended: Bool?, secondsLeft: Double = 40) async {
        var status = TunnelStatus.idle
        status.protection = .captiveWindow(expires: Date().addingTimeInterval(secondsLeft))
        status.captiveWindowExtended = extended
        await service.setStatus(status)
    }

    private func fields(_ result: CLIResult) throws -> [String: Any] {
        try #require(JSONSerialization.jsonObject(with: Data(result.output.utf8)) as? [String: Any])
    }

    @Test
    func `status says whether a window is open, the seconds left and whether it was extended`() async throws {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService())
        #expect(await cli.run(["signin", "status"]) == CLIResult(exitCode: 0, output: "no sign-in window is open\n"))
        #expect(try await fields(cli.run(["signin", "status", "--json"])) as NSDictionary == ["open": false])

        await openWindow(service, extended: false)
        let open = await cli.run(["signin", "status"])
        #expect(open.exitCode == 0)
        #expect(open.output.hasPrefix("sign-in window open; "))
        #expect(open.output.contains(" seconds left; extended: no\n"))
        let json = try await fields(cli.run(["signin", "status", "--json"]))
        #expect(json["open"] as? Bool == true)
        #expect(try (30 ... 40).contains(#require(json["secondsLeft"] as? Int)))
        #expect(json["extended"] as? Bool == false)

        await openWindow(service, extended: true)
        #expect(try await fields(cli.run(["signin", "status", "--json"]))["extended"] as? Bool == true)
        // A service older than the field cannot say; the tool does not claim either way.
        await openWindow(service, extended: nil)
        #expect(try await fields(cli.run(["signin", "status", "--json"]))["extended"] is NSNull)
        await client.disconnect()
    }

    @Test
    func `under Lockdown there is no window to extend and the tool says to turn Lockdown off`() async throws {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService())
        var status = TunnelStatus.idle
        status.protection = .blocked
        status.lockdownActive = true
        await service.setStatus(status)
        let sentence = "Lockdown is on, so there is no sign-in window. Turn Lockdown off to sign in to this network, then turn it back on."
        let text = await cli.run(["signin", "extend"])
        #expect(text.exitCode == 10)
        #expect(text.output.contains(sentence))
        let json = try await fields(cli.run(["signin", "extend", "--json"]))
        #expect(json["error"] as? String == "lockdownOn")
        #expect(json["message"] as? String == sentence)
        await client.disconnect()
    }

    @Test
    func `extend asks the service once and a second ask is refused without reaching it`() async throws {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService())
        await openWindow(service, extended: false)

        let first = await cli.run(["signin", "extend", "--json"])
        #expect(first.exitCode == 0)
        let json = try fields(first)
        #expect(json["result"] as? String == "extended")
        #expect(json["extended"] as? Bool == true)
        // The seconds shown are what the service granted (its clamp, a full window from now), not what the tool asked for.
        #expect(try (110 ... 120).contains(#require(json["secondsLeft"] as? Int)))

        let second = await cli.run(["signin", "extend"])
        #expect(second.exitCode == 10)
        #expect(second.output.hasPrefix("alreadyExtended:"))
        let asked = await service.requests.filter { if case .extendCaptiveWindow = $0 { true } else { false } }
        #expect(asked.count == 1)
        await client.disconnect()
    }

    @Test
    func `extend with no window open is refused and opens nothing`() async throws {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService())
        let result = await cli.run(["signin", "extend", "--json"])
        #expect(result.exitCode == 10)
        #expect(try fields(result)["error"] as? String == "noSignInWindow")
        let sent = await service.requests.filter {
            switch $0 {
            case .extendCaptiveWindow, .openCaptiveWindow: true
            default: false
            }
        }
        #expect(sent.isEmpty)
        await client.disconnect()
    }

    @Test
    func `extend is not sent to a service too old to say whether the window was extended`() async throws {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService())
        await openWindow(service, extended: nil)
        let result = await cli.run(["signin", "extend", "--json"])
        #expect(result.exitCode == 17)
        let json = try fields(result)
        #expect(json["error"] as? String == "serviceTooOld")
        #expect(json["nextStep"] as? String == "Open the WGEX app to finish the update.")
        let sent = await service.requests.filter { if case .extendCaptiveWindow = $0 { true } else { false } }
        #expect(sent.isEmpty)
        await client.disconnect()
    }

    @Test
    func `a protection fault during an extension keeps its own exit status`() async throws {
        let (service, _, transport, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService())
        await openWindow(service, extended: false)
        _ = try await client.connect()
        await transport.override(.error(.protectionUnknown(reason: "captivePolicyFailed")), for: .extendCaptiveWindow)
        let result = await cli.run(["signin", "extend", "--json"])
        #expect(result.exitCode == 12)
        #expect(try fields(result)["error"] as? String != "noSignInWindow")
        await client.disconnect()
    }

    @Test
    func `end with no window open says so`() async {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService())
        let result = await cli.run(["signin", "end"])
        #expect(result.exitCode == 0)
        #expect(result.output.hasPrefix("no sign-in window was open\n"))
        #expect(await service.requests.contains(.closeCaptiveWindow))
        await client.disconnect()
    }

    @Test
    func `end closes the window and reports the protection that follows`() async throws {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService())
        await openWindow(service, extended: false)
        let result = await cli.run(["signin", "end", "--json"])
        #expect(result.exitCode == 0)
        let json = try fields(result)
        #expect(json["result"] as? String == "closed")
        #expect(json["protection"] as? String == "blocked")
        #expect(await service.requests.contains(.closeCaptiveWindow))
        await client.disconnect()
    }

    @Test
    func `an unknown or missing signin action is a usage error`() async {
        let (_, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService())
        #expect(await cli.run(["signin"]).exitCode == 2)
        #expect(await cli.run(["signin", "open"]).exitCode == 2)
        #expect(await cli.run(["signin", "extend", "now"]).exitCode == 2)
        await client.disconnect()
    }
}
