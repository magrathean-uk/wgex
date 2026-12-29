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
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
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
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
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
    func `Lockdown is named also while the protection is unknown`() async throws {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
        var status = verified(.blocked, age: 21)
        status.lockdownActive = true
        await service.setStatus(status)
        let result = await cli.run(["signin", "extend", "--json"])
        #expect(result.exitCode == 10)
        #expect(try fields(result)["error"] as? String == "lockdownOn")
        await client.disconnect()
    }

    @Test
    func `extend asks the service once and a second ask is refused without reaching it`() async throws {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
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
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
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
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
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
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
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
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
        let result = await cli.run(["signin", "end"])
        #expect(result.exitCode == 0)
        #expect(result.output.hasPrefix("no sign-in window was open\n"))
        #expect(await service.requests.contains(.closeCaptiveWindow))
        await client.disconnect()
    }

    @Test
    func `end closes the window and reports the protection that follows`() async throws {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
        await openWindow(service, extended: false)
        let result = await cli.run(["signin", "end", "--json"])
        #expect(result.exitCode == 0)
        let json = try fields(result)
        #expect(json["result"] as? String == "closed")
        #expect(json["protection"] as? String == "blocked")
        #expect(await service.requests.contains(.closeCaptiveWindow))
        await client.disconnect()
    }

    /// A status the service measured just now, whose policy check is `age` seconds old.
    private func verified(_ protection: ProtectionState, age: TimeInterval) -> TunnelStatus {
        var status = TunnelStatus.idle
        status.protection = protection
        status.policyEnforcing = true
        status.captiveWindowExtended = false
        status.measuredAt = Date(); status.measuredAtContinuous = XPCClock.continuousSeconds
        status.verifiedAt = Date(); status.verifiedAtContinuous = XPCClock.continuousSeconds - age
        return status
    }

    @Test(arguments: [false, true])
    func `a window without current evidence is neither open nor closed, and is not extended`(reportedUnknown: Bool) async throws {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
        let window = ProtectionState.captiveWindow(expires: Date().addingTimeInterval(60))
        await service.setStatus(reportedUnknown ? verified(.unknown, age: 1) : verified(window, age: 21))
        for command in ["status", "extend"] {
            let text = await cli.run(["signin", command])
            #expect(text.exitCode == 12)
            #expect(text.output.hasPrefix("protectionUnknown: It is not known whether a sign-in window is open"))
            let json = await cli.run(["signin", command, "--json"])
            #expect(json.exitCode == 12)
            #expect(try fields(json)["error"] as? String == "protectionUnknown")
            #expect(try fields(json)["open"] is NSNull)
        }
        #expect(await !service.requests.contains { if case .extendCaptiveWindow = $0 { true } else { false } })
        let end = try await fields(cli.run(["signin", "end", "--json"]))
        #expect(end["result"] as? String == "closeAccepted")
        #expect(await service.requests.filter { $0 == .closeCaptiveWindow }.count == 1)
        await client.disconnect()
    }

    @Test
    func `a window and a block with current evidence are still told apart`() async throws {
        let (service, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
        await service.setStatus(verified(.captiveWindow(expires: Date().addingTimeInterval(60)), age: 1))
        #expect(try await fields(cli.run(["signin", "status", "--json"]))["open"] as? Bool == true)
        await service.setStatus(verified(.blocked, age: 1))
        #expect(try await fields(cli.run(["signin", "status", "--json"])) as NSDictionary == ["open": false])
        #expect(try await fields(cli.run(["signin", "extend", "--json"]))["error"] as? String == "noSignInWindow")
        #expect(await cli.run(["signin", "end"]).output.hasPrefix("no sign-in window was open\n"))
        await client.disconnect()
    }

    @Test
    func `end after a failed read closes once and does not say that no window was open`() async throws {
        let (service, _, transport, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
        await openWindow(service, extended: false)
        _ = try await client.connect()
        await transport.override(.error(.busy), for: .status)
        let result = await cli.run(["signin", "end"])
        #expect(result == CLIResult(exitCode: 0, output: "close accepted; it is not known whether a sign-in window was open\n"))
        await openWindow(service, extended: false)
        #expect(try await fields(cli.run(["signin", "end", "--json"])) as NSDictionary == ["result": "closeAccepted"])
        #expect(await transport.requests.filter { $0 == .closeCaptiveWindow }.count == 2)
        await client.disconnect()
    }

    @Test
    func `an extension the service granted is reported also when the window cannot be read back`() async throws {
        let (service, _, transport, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
        await openWindow(service, extended: false)
        await transport.queue([
            .statusTelemetry(StatusTelemetry(status: service.status)),
            .statusTelemetry(StatusTelemetry(status: verified(.captiveWindow(expires: Date().addingTimeInterval(60)), age: 21))),
        ], for: .status)
        let result = await cli.run(["signin", "extend", "--json"])
        #expect(result.exitCode == 0)
        #expect(try fields(result)["result"] as? String == "extended")
        #expect(try fields(result)["open"] is NSNull)

        await openWindow(service, extended: false)
        await transport.queue([
            .statusTelemetry(StatusTelemetry(status: service.status)), .statusTelemetry(StatusTelemetry(status: verified(
                .unknown,
                age: 1,
            ))),
        ], for: .status)
        let text = await cli.run(["signin", "extend"])
        // Nothing invites a second ask, which the service would refuse.
        #expect(text == CLIResult(
            exitCode: 0, output: "extended\nThe time left could not be read back. Run wgex signin status to see it.\n",
        ))
        await client.disconnect()
    }

    @Test
    func `an unknown or missing signin action is a usage error`() async {
        let (_, _, _, client) = clientFixture()
        let cli = WGEXCLICore(client: client, service: IdleService(), catalog: .empty)
        #expect(await cli.run(["signin"]).exitCode == 2)
        #expect(await cli.run(["signin", "open"]).exitCode == 2)
        #expect(await cli.run(["signin", "extend", "now"]).exitCode == 2)
        await client.disconnect()
    }
}
