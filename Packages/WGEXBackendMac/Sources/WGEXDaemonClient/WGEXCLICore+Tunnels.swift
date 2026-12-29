// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// A finished command carried as the failure side of a step that may end it early.
extension CLIResult: Error {}

internal extension WGEXCLICore {
    /// Exit codes the tunnel commands add (documented in usage).
    enum TunnelExit {
        internal static let notFound: Int32 = 21
        internal static let ambiguous: Int32 = 22
        internal static let file: Int32 = 23
        internal static let importRefused: Int32 = 24
        internal static let appAnswer: Int32 = 25
        internal static let appNotRunning: Int32 = 3
        internal static let declined: Int32 = 10
    }

    /// Rewrites the tunnel argument of a command from a name to its UUID, so every command below takes both (`killswitch` and
    /// `export` need the saved tunnel itself and use `savedTunnel`). A command whose
    /// shape is wrong is returned untouched and ends as usage, exactly as before. A name that matches nothing, or more than
    /// one tunnel, ends the command here with the candidates listed.
    func resolvingTunnelArgument(_ args: [String], json: Bool) -> Result<[String], CLIResult> {
        let index: Int? = switch args.first {
        case "up" where args.count == 2: 1
        case "down" where args.count == 2: 1
        case "on-demand" where args.count == 3: 1
        case "boot-intent" where args.count == 3: 1
        case "cutover" where args.count == 5 && args[1] == "start": 2
        default: nil
        }
        // An option (`up --help`) is never a name; a tunnel whose name starts with a dash is reached by its UUID.
        guard let index, !args[index].hasPrefix("-") else { return .success(args) }
        switch tunnelID(args[index], json: json, in: catalog) {
        case let .success(id):
            var resolved = args
            resolved[index] = id.uuidString
            return .success(resolved)
        case let .failure(result): return .failure(result)
        }
    }

    /// The saved tunnel a command names, resolved and taken from one reading of the store, so that a change between two
    /// readings never turns a name into another tunnel.
    func savedTunnel(_ argument: String, json: Bool) -> Result<TunnelProfile, CLIResult> {
        let reading = Result { try catalog.read() }
        switch tunnelID(argument, json: json, in: CLITunnelCatalog { try reading.get() }) {
        case let .failure(result): return .failure(result)
        case let .success(id):
            guard let profile = (try? reading.get())?.tunnels.first(where: { $0.id == id }) else {
                return .failure(render(
                    ["error": "tunnelNotFound", "id": id.uuidString], json: json,
                    text: "tunnelNotFound: no saved tunnel has that UUID; run wgex list\n", code: TunnelExit.notFound,
                ))
            }
            return .success(profile)
        }
    }

    func tunnelID(_ argument: String, json: Bool, in catalog: CLITunnelCatalog) -> Result<UUID, CLIResult> {
        // A name is looked up in the store of the user this process runs as; under sudo that is root's, which is empty.
        if UUID(uuidString: argument) == nil, effectiveUserID() == 0 { return .failure(runWithoutSudo(json: json)) }
        do {
            switch try CLITunnelResolution.resolve(argument, catalog: catalog) {
            case let .found(id): return .success(id)
            case let .notFound(name):
                let shown = CLIText.plain(name)
                return .failure(render(
                    ["error": "tunnelNotFound", "name": name], json: json,
                    text: "tunnelNotFound: no tunnel is named \"\(shown)\"; run wgex list\n", code: TunnelExit.notFound,
                ))
            case let .nameUnreliable(_, unreadable):
                return .failure(render(
                    ["error": "nameUnreliable", "unreadable": unreadable], json: json,
                    text: "nameUnreliable: \(unreadable) saved tunnel(s) cannot be read here, so a name might match one of them; "
                        + "use the UUID (wgex list shows it) or open WGEX\n",
                    code: TunnelExit.ambiguous,
                ))
            case let .ambiguous(name, candidates):
                let rows = candidates.map { "  \($0.id.uuidString)  \(CLIText.plain($0.name))" }.joined(separator: "\n")
                let fields: [String: Any] = [
                    "error": "tunnelAmbiguous", "name": name,
                    "candidates": candidates.map { ["id": $0.id.uuidString, "name": $0.name] },
                ]
                return .failure(render(
                    fields, json: json,
                    text: "tunnelAmbiguous: \"\(CLIText.plain(name))\" is the UUID of one tunnel and the name of another, or the name of "
                        + "\(candidates.count) tunnels; use the UUID of the one you mean, and rename the others in WGEX:\n\(rows)\n",
                    code: TunnelExit.ambiguous,
                ))
            }
        } catch {
            return .failure(render(
                ["error": "storeUnreadable"], json: json,
                text: "storeUnreadable: the tunnel list could not be read; use the UUID or open WGEX\n", code: 16,
            ))
        }
    }

    /// The commands this file and its sibling add; `run` hands them over by name.
    func tunnelCommand(_ args: [String], json: Bool) async -> CLIResult {
        switch args.first {
        case "list": await list(Array(args.dropFirst()), json: json)
        case "killswitch": await killSwitch(args, json: json)
        case "export": await export(Array(args.dropFirst()), json: json)
        default: await importConfigurations(Array(args.dropFirst()), json: json)
        }
    }

    // MARK: list

    /// `wgex list`: every saved tunnel with its state. The store is read, never written; the state comes from the daemon.
    func list(_ args: [String], json: Bool) async -> CLIResult {
        guard args.isEmpty else { return usage(json: json) }
        let reading: CLITunnelReading
        do { reading = try catalog.read() } catch {
            return render(
                ["error": "storeUnreadable"], json: json, text: "storeUnreadable: the tunnel list could not be read\n", code: 16,
            )
        }
        let telemetry = try? await observe()
        let status = telemetry?.status
        let ordered = reading.tunnels.sorted {
            let order = $0.name.localizedStandardCompare($1.name)
            return order == .orderedSame ? $0.id.uuidString < $1.id.uuidString : order == .orderedAscending
        }
        let rows: [[String: Any]] = ordered.map { profile in
            [
                "id": profile.id.uuidString, "name": profile.name, "state": Self.listState(profile.id, status),
                "killSwitch": profile.protection.killSwitch,
                "onDemand": status?.onDemand?.armedProfileID == profile.id,
            ]
        }
        let fields: [String: Any] = ["tunnels": rows, "daemonReachable": status != nil, "unreadable": reading.unreadable]
        var text = ordered.isEmpty ? "no tunnels\n" : Self.table(rows, measured: status != nil)
        if status == nil { text += "daemon unavailable: states are unknown\n" }
        if reading.unreadable > 0 { text += "\(reading.unreadable) saved tunnel(s) cannot be read here; open WGEX\n" }
        return render(fields, json: json, text: text)
    }

    private static func listState(_ id: UUID, _ status: TunnelStatus?) -> String {
        guard let status else { return "unknown" }
        guard status.activeProfileID == id else { return "idle" }
        switch status.phase {
        case .idle: return "idle"
        case .active: return status.awaitsFirstHandshake ? "connecting" : "connected"
        default: return phase(status.phase)
        }
    }

    /// Without an answer from the service (`measured` false) nothing is known about on-demand, so no row says `off`.
    private static func table(_ rows: [[String: Any]], measured: Bool) -> String {
        func cells(_ row: [String: Any]) -> [String] {
            [
                CLIText.plain(row["name"] as? String ?? ""), row["id"] as? String ?? "", row["state"] as? String ?? "",
                (row["killSwitch"] as? Bool) == true ? "on" : "off",
                measured ? ((row["onDemand"] as? Bool) == true ? "on" : "off") : "unknown",
            ]
        }
        let all = [["NAME", "UUID", "STATE", "KILL SWITCH", "ON-DEMAND"]] + rows.map(cells)
        let widths = (0 ..< 5).map { column in all.map { $0[column].count }.max() ?? 0 }
        return all.map { row in
            row.enumerated().map { $0.offset == 4 ? $0.element : CLIText.padded($0.element, widths[$0.offset]) }
                .joined(separator: "  ")
        }.joined(separator: "\n") + "\n"
    }

    // MARK: killswitch

    /// `wgex killswitch <tunnel> on|off`. The change is a save of the tunnel, which needs its keys from the Keychain and the
    /// app's crash-safe save, so the running app makes it: `on` at once, `off` after the person approves a prompt there. This
    /// tool saves nothing itself and, after a "done", reads the saved tunnel again and reports what is actually stored.
    func killSwitch(_ args: [String], json: Bool) async -> CLIResult {
        // An option is never a name, as in `resolvingTunnelArgument`.
        guard args.count == 3, !args[1].hasPrefix("-"), ["on", "off"].contains(args[2]) else { return usage(json: json) }
        let enabled = args[2] == "on"
        let profile: TunnelProfile
        switch savedTunnel(args[1], json: json) {
        case let .failure(result): return result
        case let .success(saved): profile = saved
        }
        let id = profile.id
        let name = CLIText.plain(profile.name)
        guard profile.protection.killSwitch != enabled else {
            return render(
                ["result": "unchanged", "killSwitch": enabled, "id": id.uuidString], json: json,
                text: "kill switch is already \(args[2]) for \"\(name)\"\n",
            )
        }
        let answer = await askApp(
            CLIAppRequest(action: .setKillSwitch, profileID: id, enabled: enabled), expecting: .done, json: json,
        )
        if case let .failure(result) = answer { return result }
        // The answer file is only a hint: any program of this user can write one. What counts is what is stored.
        guard let stored = (try? catalog.read())?.tunnels.first(where: { $0.id == id }), stored.protection.killSwitch == enabled else {
            return render(
                ["error": "answerMismatch", "id": id.uuidString], json: json,
                text: "answerMismatch: WGEX reported the change as done, but the saved kill switch for \"\(name)\" is not \(args[2]). "
                    + "Do not rely on it; run wgex list\n",
                code: TunnelExit.appAnswer,
            )
        }
        let how = enabled ? "turned on by the running WGEX app" : "turned off by the running WGEX app after the prompt there was approved"
        return render(
            ["result": enabled ? "killSwitchOn" : "killSwitchOff", "id": id.uuidString, "handledBy": "app"], json: json,
            text: "kill switch \(args[2]) for \"\(name)\" (\(how); saved state checked)\n",
        )
    }

    func runWithoutSudo(json: Bool) -> CLIResult {
        render(
            ["error": "runWithoutSudo"], json: json,
            text: "runWithoutSudo: this command works on your own tunnels and your own WGEX app; run it without sudo\n", code: 2,
        )
    }

    /// Sends `request` to the running app and maps anything but the answer the command expects to the command's result.
    func askApp(_ request: CLIAppRequest, expecting success: CLIAppResponse.Status, json: Bool) async -> Result<CLIAppResponse, CLIResult> {
        guard app.isRunning() else {
            return .failure(render(
                ["error": "appNotRunning"], json: json,
                text: "appNotRunning: open WGEX and run the command again. The command line tool cannot reach your keys "
                    + "or save tunnels itself; the running app does it.\n",
                code: TunnelExit.appNotRunning,
            ))
        }
        let answer: CLIAppResponse
        do { answer = try await app.send(request) } catch let error as CLIAppSpoolError
            where error == .unsafeDirectory || error == .writeFailed
        {
            return .failure(render(
                ["error": "spoolUnsafe"], json: json,
                text: "spoolUnsafe: the folder this tool shares with WGEX (~/Library/Application Support/WGEX/cli-requests) is not "
                    + "private to you or cannot be written; nothing was sent. Fix its owner and mode (0700) or remove it.\n",
                code: TunnelExit.appAnswer,
            ))
        } catch {
            return .failure(render(
                ["error": "noAnswer"], json: json,
                text: "noAnswer: WGEX did not answer in time. Nothing was changed unless it answered just now; run wgex list to check.\n",
                code: TunnelExit.appAnswer,
            ))
        }
        if answer.status == success { return .success(answer) }
        return .failure(refusal(for: answer.status, json: json))
    }

    /// What the command says when the app's answer is anything but the one it asked for.
    private func refusal(for status: CLIAppResponse.Status, json: Bool) -> CLIResult {
        switch status {
        case .declined:
            return render(["error": "declined"], json: json, text: "declined: nothing changed\n", code: TunnelExit.declined)
        case .declinedRecently:
            return render(
                ["error": "declinedRecently"], json: json,
                text: "declinedRecently: a request like this was refused in WGEX a moment ago, so WGEX ignores it for ten minutes; "
                    + "nothing changed\n",
                code: TunnelExit.declined,
            )
        case .notFound, .busy, .failed:
            let why = switch status {
            case .busy: "WGEX is showing a prompt, editing, importing or saving; try again in a moment"
            case .notFound: "WGEX has no such tunnel"
            default: "WGEX could not do it"
            }
            return render(
                ["error": status.rawValue, "reason": why], json: json, text: "\(status.rawValue): \(why); nothing changed\n",
                code: TunnelExit.appAnswer,
            )
        case .done, .opened:
            return render(
                ["error": "unexpectedAnswer"], json: json,
                text: "unexpectedAnswer: WGEX answered something this command did not ask; nothing can be assumed\n",
                code: TunnelExit.appAnswer,
            )
        }
    }
}
