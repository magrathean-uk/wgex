// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore

internal extension WGEXCLICore {
    func render(_ fields: [String: Any], json: Bool, text: String, code: Int32 = 0) -> CLIResult {
        guard json else { return CLIResult(exitCode: code, output: text) }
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

    /// The refusal's message and next step, in the JSON fields and on the text line of an error.
    static func sayAnotherVPN(_ fields: inout [String: Any], _ text: inout String) {
        fields["message"] = anotherVPNMessage; fields["nextStep"] = anotherVPNNextStep
        text += ": " + anotherVPNMessage + " " + anotherVPNNextStep
    }

    /// What a status read says about a start that failed for another VPN; nothing for any other state.
    static func failedStatusFields(_ status: TunnelStatus) -> [String: Any] {
        guard case .failed(.anotherVPNActive, _, _) = status.phase else { return [:] }
        return ["failure": anotherVPNName, "message": anotherVPNMessage, "nextStep": anotherVPNNextStep]
    }

    static func failedStatusText(_ status: TunnelStatus) -> String {
        guard case .failed(.anotherVPNActive, _, _) = status.phase else { return "" }
        return "failure: \(anotherVPNName): \(anotherVPNMessage) \(anotherVPNNextStep)\n"
    }
}
