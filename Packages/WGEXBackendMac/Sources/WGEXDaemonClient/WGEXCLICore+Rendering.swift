// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

internal extension WGEXCLICore {
    /// `report`: the text is the command's report although its exit status is not 0 (see `CLIResult.isError`).
    func render(_ fields: [String: Any], json: Bool, text: String, code: Int32 = 0, report: Bool = false) -> CLIResult {
        guard json else { return CLIResult(exitCode: code, output: text, isError: code != 0 && !report) }
        let bytes = (try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data()
        return CLIResult(exitCode: code, output: CLIText.escapingUnsafe(json: String(decoding: bytes, as: UTF8.self)) + "\n")
    }

    static func phase(_ phase: TunnelPhase) -> String {
        switch phase {
        case .idle: "idle"
        case .preparing: "preparing"
        case .configuring: "configuring"
        case .active: "active"
        case .reasserting: "reasserting"
        case .captiveWindow: "captiveWindow"
        case .stopping: "stopping"
        case .failed: "failed"
        }
    }

    /// A start the service refused because routes that are not WGEX's are in the way (another VPN, or the official WireGuard
    /// app). Fixed copy, the same sentence the app shows; nothing was changed.
    static let anotherVPNName = "anotherVPNActive"
    static let anotherVPNMessage = "Another VPN, or the official WireGuard app, seems to be connected on this Mac, so WGEX did not connect."
    static let anotherVPNNextStep = "Turn the other VPN off first, then try again."

    /// The service is newer than this command, which an old copy or a return to an older build leaves behind.
    static let toolTooOldMessage = "The background service is newer than this command."
    static let toolTooOldNextStep = "Update WGEX, then try again."

    /// Said only when a trial command got no answer, or a rollback that did not finish. The service itself replays its journal
    /// and undoes an unconfirmed trial whenever it starts, so starting it again is the recovery; no step needs its files.
    var trialRecovery: String {
        """
        The trial may still be running. Take these steps in order until the network is back:
        1. wgex cutover abort
        2. sudo /bin/launchctl kickstart -k system/\(identifiers.daemonService)
        3. Restart the Mac.
        The service undoes a trial that was not confirmed each time it starts. More: \(Self.trialRecoveryPage)
        """
    }

    static let trialRecoveryPage =
        "https://github.com/magrathean-uk/wgex/blob/main/docs/command-line.md#if-the-service-does-not-answer-during-a-trial"

    /// What a status read says about the cause of a failure, by the name the same error has as an answer; nothing for any other
    /// state.
    static func failedStatusFields(_ status: TunnelStatus) -> [String: Any] {
        guard let name = failureName(status.phase) else { return [:] }
        guard name == anotherVPNName else { return ["failure": name] }
        return ["failure": name, "message": anotherVPNMessage, "nextStep": anotherVPNNextStep]
    }

    static func failedStatusText(_ status: TunnelStatus) -> String {
        guard let name = failureName(status.phase) else { return "" }
        return name == anotherVPNName ? "failure: \(name): \(anotherVPNMessage) \(anotherVPNNextStep)\n" : "failure: \(name)\n"
    }

    /// Nil for the service's general failure too: its name as an answer says that the service is missing, and here it answered.
    private static func failureName(_ phase: TunnelPhase) -> String? {
        guard case let .failed(error, _, _) = phase, error != .backendUnavailable else { return nil }
        return DaemonError.tunnel(error).presentation.cliName
    }
}
