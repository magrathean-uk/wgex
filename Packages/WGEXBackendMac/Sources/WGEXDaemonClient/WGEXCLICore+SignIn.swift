// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// `wgex signin status|extend|end`: the app's sign-in window (its menu says "Sign In", its setting "Sign-in window"), asked of
/// the background service directly. The service authorises each request itself (the tunnel's owner, at the console); the app
/// is not involved and need not be running.
extension WGEXCLICore {
    /// The most an extension can ask for. The service clamps to its own sign-in window length, which is what a person gets.
    private static let extensionRequestSeconds = 3600

    /// Exit status 10 (declined) is the table's row for a request the service refused with nothing wrong on either side.
    private static let refusedCode: Int32 = 10

    /// Exit status 17 is the table's row for a background service this tool cannot talk to as it is.
    private static let staleServiceCode: Int32 = 17

    internal func signIn(_ args: [String], json: Bool) async throws -> CLIResult {
        guard args.count == 2 else { return usage(json: json) }
        switch args[1] {
        case "status": return try await signInStatus(json: json)
        case "extend": return try await signInExtend(json: json)
        case "end": return try await signInEnd(json: json)
        default: return usage(json: json)
        }
    }

    private func signInStatus(json: Bool) async throws -> CLIResult {
        let telemetry = try await observe()
        return render(Self.signInFields(telemetry.status), json: json, text: Self.signInText(telemetry.status))
    }

    private func signInExtend(json: Bool) async throws -> CLIResult {
        let before = try await observe().status
        if let refusal = signInRefusal(before, json: json) { return refusal }
        do {
            guard case .ok = try await client.request(.extendCaptiveWindow(seconds: Self.extensionRequestSeconds)) else {
                throw DaemonError.malformedMessage
            }
        } catch DaemonError.protectionUnknown(reason: "captiveLockdown") {
            return lockdownRefusal(json: json)
        } catch DaemonError.tunnel(.backendUnavailable) {
            // The service answers a refusal with this one generic error. Say which it was from the state it holds now. Every
            // other failure (protection unknown after a failed policy load, authorisation, protocol) keeps its own exit status.
            if let now = try? await observe().status, let refusal = signInRefusal(now, json: json) {
                return refusal
            }
            throw DaemonError.tunnel(.backendUnavailable)
        }
        let after = try await observe().status
        var fields = Self.signInFields(after)
        fields["result"] = "extended"
        return render(fields, json: json, text: "extended\n" + Self.signInText(after))
    }

    private func signInEnd(json: Bool) async throws -> CLIResult {
        // Read first only to say what happened; the close is sent either way, so a window is never left open by a stale read.
        var wasOpen = true
        if let before = try? await observe().status, case .captiveWindow = before.protection {} else { wasOpen = false }
        guard case .ok = try await client.request(.closeCaptiveWindow) else { throw DaemonError.malformedMessage }
        let after = try? await observe().status
        var fields: [String: Any] = ["result": wasOpen ? "closed" : "notOpen"]
        var text = wasOpen ? "sign-in window closed\n" : "no sign-in window was open\n"
        if let after {
            fields["protection"] = Self.protection(after.protection)
            text += "protection: " + Self.protection(after.protection) + "\n"
        }
        return render(fields, json: json, text: text)
    }

    /// The refusal for a status that cannot be extended: no window is open, its one extension was used, or the service is too
    /// old to say. An absent flag never reads as "not yet extended": a service that old opens a window when asked to extend.
    private func signInRefusal(_ status: TunnelStatus, json: Bool) -> CLIResult? {
        guard case .captiveWindow = status.protection else {
            if status.lockdownActive == true { return lockdownRefusal(json: json) }
            return render(
                ["error": "noSignInWindow"], json: json, text: "noSignInWindow: no sign-in window is open\n", code: Self.refusedCode,
            )
        }
        switch status.captiveWindowExtended {
        case false?: return nil
        case true?:
            return render(
                ["error": "alreadyExtended"], json: json, text: "alreadyExtended: this window was extended once\n", code: Self.refusedCode,
            )
        case nil:
            return render(
                ["error": "serviceTooOld", "message": Self.versionMismatchMessage, "nextStep": Self.versionMismatchNextStep],
                json: json, text: "serviceTooOld: " + Self.versionMismatchMessage + " " + Self.versionMismatchNextStep + "\n",
                code: Self.staleServiceCode,
            )
        }
    }

    /// Lockdown allows nothing outside a tunnel, so no window opens or extends under it.
    private func lockdownRefusal(json: Bool) -> CLIResult {
        render(
            ["error": "lockdownOn", "message": SignInLockdownCopy.message], json: json,
            text: "lockdownOn: " + SignInLockdownCopy.message + "\n", code: Self.refusedCode,
        )
    }

    private static func secondsLeft(_ status: TunnelStatus, until expires: Date) -> Int {
        max(0, Int(expires.timeIntervalSince(status.measuredAt ?? Date())))
    }

    private static func signInFields(_ status: TunnelStatus) -> [String: Any] {
        guard case let .captiveWindow(expires) = status.protection else { return ["open": false] }
        return [
            "open": true, "secondsLeft": secondsLeft(status, until: expires),
            "expiresAt": ISO8601DateFormatter().string(from: expires),
            // Null from a service older than the field: it cannot say.
            "extended": status.captiveWindowExtended.map { $0 as Any } ?? NSNull() as Any,
        ]
    }

    private static func signInText(_ status: TunnelStatus) -> String {
        guard case let .captiveWindow(expires) = status.protection else { return "no sign-in window is open\n" }
        let extended = switch status.captiveWindowExtended {
        case true?: "extended: yes"
        case false?: "extended: no"
        case nil: "extended: unknown"
        }
        return "sign-in window open; \(secondsLeft(status, until: expires)) seconds left; \(extended)\n"
            + "Traffic is not protected until the window ends.\n"
    }
}
