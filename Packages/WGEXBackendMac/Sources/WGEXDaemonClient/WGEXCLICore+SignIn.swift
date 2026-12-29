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

    /// Exit status 12 is the table's row for protection the service has not confirmed.
    private static let unknownCode: Int32 = 12
    private static let unknownWindowMessage =
        "It is not known whether a sign-in window is open: the service has not confirmed the protection. Run wgex status, then try again."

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

    /// Whether a sign-in window is open; nil when a reading cannot say. `observe` already turned a measurement that is too old, or
    /// one whose verification has expired, into unknown protection.
    private static func windowIsOpen(_ status: TunnelStatus) -> Bool? {
        switch status.protection {
        case .captiveWindow: true
        case .unknown: nil
        case .protected, .blocked, .unprotected, .unsupported: false
        }
    }

    private func signInStatus(json: Bool) async throws -> CLIResult {
        let status = try await observe().status
        guard Self.windowIsOpen(status) != nil else { return unknownWindow(json: json) }
        return render(Self.signInFields(status), json: json, text: Self.signInText(status))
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
        // Read first only to say what happened; the close is sent either way, so a window is never left open by a stale read. The
        // answer to the close says that none is open now, not whether one was.
        let wasOpen = await (try? observe().status).flatMap(Self.windowIsOpen)
        guard case .ok = try await client.request(.closeCaptiveWindow) else { throw DaemonError.malformedMessage }
        let after = try? await observe().status
        let (result, said) = switch wasOpen {
        case true?: ("closed", "sign-in window closed\n")
        case false?: ("notOpen", "no sign-in window was open\n")
        case nil: ("closeAccepted", "close accepted; it is not known whether a sign-in window was open\n")
        }
        var fields: [String: Any] = ["result": result], text = said
        if let after {
            fields["protection"] = Self.protection(after.protection)
            text += "protection: " + Self.protection(after.protection) + "\n"
        }
        return render(fields, json: json, text: text)
    }

    /// The refusal for a status that cannot be extended: it does not say whether a window is open, none is open, its one
    /// extension was used, or the service is too old to say. An absent flag never reads as "not yet extended": a service that
    /// old opens a window when asked to extend.
    private func signInRefusal(_ status: TunnelStatus, json: Bool) -> CLIResult? {
        guard case .captiveWindow = status.protection else {
            // A setting, not a measurement: under Lockdown no window extends, whatever the protection reads.
            if status.lockdownActive == true { return lockdownRefusal(json: json) }
            if Self.windowIsOpen(status) == nil { return unknownWindow(json: json) }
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

    /// The exit status and the name of every other answer that needs a protection the service has not confirmed.
    private func unknownWindow(json: Bool) -> CLIResult {
        render(
            ["error": "protectionUnknown", "message": Self.unknownWindowMessage, "open": NSNull()], json: json,
            text: "protectionUnknown: " + Self.unknownWindowMessage + "\n", code: Self.unknownCode,
        )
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
        guard case let .captiveWindow(expires) = status.protection else {
            return ["open": windowIsOpen(status).map { $0 as Any } ?? NSNull() as Any]
        }
        return [
            "open": true, "secondsLeft": secondsLeft(status, until: expires),
            "expiresAt": ISO8601DateFormatter().string(from: expires),
            // Null from a service older than the field: it cannot say.
            "extended": status.captiveWindowExtended.map { $0 as Any } ?? NSNull() as Any,
        ]
    }

    private static func signInText(_ status: TunnelStatus) -> String {
        guard case let .captiveWindow(expires) = status.protection else {
            // Only after an extension that was granted: asked for a second time it would be refused.
            guard windowIsOpen(status) != nil else { return "The time left could not be read back. Run wgex signin status to see it.\n" }
            return "no sign-in window is open\n"
        }
        let extended = switch status.captiveWindowExtended {
        case true?: "extended: yes"
        case false?: "extended: no"
        case nil: "extended: unknown"
        }
        return "sign-in window open; \(secondsLeft(status, until: expires)) seconds left; \(extended)\n"
            + "Traffic is not protected until the window ends.\n"
    }
}
