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
}
