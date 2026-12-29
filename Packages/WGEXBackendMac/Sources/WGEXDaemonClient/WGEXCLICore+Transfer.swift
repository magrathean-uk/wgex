// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore

/// `wgex import` and `wgex export`. Import needs what the command line cannot reach, the Keychain items and the app's
/// crash-safe profile repository: it reviews the file here with the app's own rules and hands it to the running app, which
/// shows its review and saves only when the person adds. Export is keyless from here; keys are exported inside the app.
internal extension WGEXCLICore {
    // MARK: import

    func importConfigurations(_ args: [String], json: Bool) async -> CLIResult {
        let dryRun = args.contains("--dry-run")
        let files = args.filter { $0 != "--dry-run" }
        guard files.count == 1, !files[0].hasPrefix("-") else { return usage(json: json) }
        let file = Self.absoluteURL(files[0])
        let reading: CLITunnelReading
        do { reading = try catalog.read() } catch {
            return render(
                ["error": "storeUnreadable"], json: json,
                text: "storeUnreadable: the saved tunnels could not be read, so the file cannot be reviewed\n", code: 16,
            )
        }
        let report: CLIImportReport
        switch CLIImportReader.review(file: file, existing: reading.tunnels) {
        case let .success(value): report = value
        case let .failure(failure):
            return render(
                ["error": failure.rawValue, "message": failure.message], json: json,
                text: "\(failure.rawValue): \(failure.message)\n", code: failure == .notFound ? TunnelExit.notFound : TunnelExit.file,
            )
        }
        var fields = Self.importFields(report, dryRun: dryRun)
        let text = Self.importText(report)
        guard report.addable > 0 else {
            fields["error"] = "importRefused"
            return render(
                fields,
                json: json,
                text: text + "importRefused: nothing in this file can be added\n",
                code: TunnelExit.importRefused, report: true,
            )
        }
        if dryRun {
            fields["result"] = "dryRun"
            return render(fields, json: json, text: text + "dry run: nothing was saved\n")
        }
        return await handOver(file, fields: fields, text: text, json: json)
    }

    /// The review stands; the running app now gets the file and does the rest in its own review.
    private func handOver(_ file: URL, fields: [String: Any], text: String, json: Bool) async -> CLIResult {
        var fields = fields
        guard app.isRunning() else {
            fields["error"] = "appNotRunning"
            return render(
                fields, json: json,
                text: text + "appNotRunning: open WGEX and run the command again. The command line tool cannot save tunnels "
                    + "or keys itself; the running app does, after you review there.\n",
                code: TunnelExit.appNotRunning, report: true,
            )
        }
        guard await app.openForImport(file) else {
            fields["error"] = "failed"
            return render(
                fields, json: json, text: text + "failed: the file could not be opened in WGEX; nothing was saved\n",
                code: TunnelExit.appAnswer, report: true,
            )
        }
        fields["result"] = "sentToApp"
        return render(
            fields, json: json,
            text: text + "sent to the running WGEX app: review it there and choose Add. Nothing is saved until you do.\n",
        )
    }

    private static func importText(_ report: CLIImportReport) -> String {
        var text = ""
        for item in report.items {
            let name = CLIText.plain(item.name)
            switch item.outcome {
            case .ready: text += "ready: \"\(name)\"\n"
            case let .renamed(unique): text += "ready: \"\(name)\", added as \"\(CLIText.plain(unique))\" because the name is in use\n"
            case .blocked: text += "cannot be added: \"\(name)\"\n"
            }
            for match in item.matches {
                let saved = CLIText.plain(item.matchNames[match.id] ?? "a saved tunnel")
                let why = match.sameName && match.samePublicKey ? "name and key" : match.sameName ? "name" : "private key"
                let offer = item.replacementRefused
                    ? "this file is unfinished, so the app only adds it as a new tunnel" : "the app offers Replace or Add as a new tunnel"
                text += "  note: \"\(saved)\" has the same \(why); \(offer)\n"
            }
            for issue in item.errors { text += "  error: " + describe(issue) + "\n" }
            for issue in item.warnings { text += "  warning: " + describe(issue) + "\n" }
        }
        var counts = ["\(report.addable) ready to add"]
        if report.blocked > 0 { counts.append("\(report.blocked) cannot be added") }
        return text + counts.joined(separator: ", ") + "\n"
    }

    private static func describe(_ issue: ConfigDiagnostic) -> String {
        (issue.line.map { "line \($0): " } ?? "") + CLIText.plain(issue.message)
    }

    private static func importFields(_ report: CLIImportReport, dryRun: Bool) -> [String: Any] {
        func issue(_ value: ConfigDiagnostic) -> [String: Any] {
            ["code": value.code.rawValue, "line": value.line as Any, "message": value.message]
        }
        let items: [[String: Any]] = report.items.map { item in
            var row: [String: Any] = [
                "source": item.source, "name": item.name, "errors": item.errors.map(issue), "warnings": item.warnings.map(issue),
                "matches": item.matches.map {
                    ["id": $0.id.uuidString, "sameName": $0.sameName, "samePublicKey": $0.samePublicKey] as [String: Any]
                },
            ]
            switch item.outcome {
            case .ready: row["result"] = "ready"; row["addedAs"] = item.name
            case let .renamed(unique): row["result"] = "renamed"; row["addedAs"] = unique
            case .blocked: row["result"] = "blocked"; row["addedAs"] = NSNull()
            }
            return row
        }
        return ["dryRun": dryRun, "tunnels": items, "ready": report.addable, "blocked": report.blocked]
    }

    // MARK: export

    /// `wgex export <tunnel> [--out FILE]` writes the tunnel WITHOUT its private key or preshared keys, from the read-only
    /// saved tunnels, and needs no app. `wgex export <tunnel> --with-keys` and `wgex export --all` write nothing and name no
    /// path: they ask the running app to open its own export sheet (or its Export All flow), where the person chooses the
    /// file in the app's save panel and confirms the keys. A request carries a tunnel identifier or "all", nothing else.
    func export(_ args: [String], json: Bool) async -> CLIResult {
        guard let options = ExportOptions(args), options.all != (options.tunnel != nil) else { return usage(json: json) }
        let withKeys = options.all || options.withKeys
        if withKeys {
            guard options.out == nil, !options.stdout else {
                return render(
                    ["error": "keysStayInApp"], json: json,
                    text: "keysStayInApp: keys are never written to a path or printed by this command. Run it without --out or "
                        + "--stdout; you choose the file in WGEX.\n",
                    code: 2,
                )
            }
            return await openExportInApp(options, json: json)
        }
        guard !(options.stdout && options.out != nil), let tunnel = options.tunnel else { return usage(json: json) }
        switch savedTunnel(tunnel, json: json) {
        case let .failure(result): return result
        case let .success(profile): return exportWithoutKeys(profile, to: options.out, json: json)
        }
    }

    private func exportWithoutKeys(_ profile: TunnelProfile, to out: String?, json: Bool) -> CLIResult {
        let text = serialiseWgQuick(profile)
        let name = CLIText.plain(profile.name)
        guard let out else {
            if json {
                return render(
                    ["result": "exported", "keys": false, "id": profile.id.uuidString, "configuration": text],
                    json: true,
                    text: "",
                )
            }
            // To a terminal, anything that could drive it is shown as `?`; to a file or pipe the text is exact.
            return CLIResult(exitCode: 0, output: isatty(STDOUT_FILENO) != 0 ? CLIText.plainKeepingLines(text) : text)
        }
        let url = Self.absoluteURL(out)
        switch CLIKeylessExport.writeNew(text, to: url) {
        case .created:
            return render(
                ["result": "exported", "keys": false, "path": url.path, "id": profile.id.uuidString], json: json,
                text: "exported \"\(name)\" to \(CLIText.plain(url.path)) without its private key or preshared keys; "
                    + "use --with-keys to export the keys in WGEX\n",
            )
        case .exists:
            return render(
                ["error": "outputExists"], json: json,
                text: "outputExists: \(CLIText.plain(url.path)) already exists; choose a new name\n", code: TunnelExit.file,
            )
        case .folderMissing:
            return render(
                ["error": "outputFolderMissing"], json: json,
                text: "outputFolderMissing: the folder for --out does not exist\n", code: TunnelExit.file,
            )
        case .failed:
            return render(
                ["error": "outputFailed"], json: json, text: "outputFailed: the file could not be written; nothing was kept\n",
                code: TunnelExit.file,
            )
        }
    }

    private func openExportInApp(_ options: ExportOptions, json: Bool) async -> CLIResult {
        var request = CLIAppRequest(action: .openExportAll)
        var name: String?
        if let tunnel = options.tunnel {
            switch savedTunnel(tunnel, json: json) {
            case let .failure(result): return result
            case let .success(profile): request = CLIAppRequest(action: .openExport, profileID: profile.id); name = profile.name
            }
        }
        if case let .failure(result) = await askApp(request, expecting: .opened, json: json) { return result }
        let what = name.map { "the export sheet for \"\(CLIText.plain($0))\"" } ?? "the Export All flow"
        return render(
            ["result": "openedInApp", "scope": name == nil ? "all" : "tunnel", "handledBy": "app"], json: json,
            text: "WGEX opened \(what). Choose where to save and confirm the keys there; this command wrote nothing.\n",
        )
    }

    /// The tunnel an export names, as the saved list has it.
    private func savedTunnel(_ argument: String, json: Bool) -> Result<TunnelProfile, CLIResult> {
        switch tunnelID(argument, json: json) {
        case let .failure(result): return .failure(result)
        case let .success(id):
            guard let profile = (try? catalog.read())?.tunnels.first(where: { $0.id == id }) else {
                return .failure(render(
                    ["error": "tunnelNotFound", "id": id.uuidString], json: json,
                    text: "tunnelNotFound: no saved tunnel has that UUID; run wgex list\n", code: TunnelExit.notFound,
                ))
            }
            return .success(profile)
        }
    }

    /// The flags of `wgex export`; nil for anything it does not know.
    private struct ExportOptions {
        var all = false, stdout = false, withKeys = false
        var out: String?
        var tunnel: String?

        init?(_ args: [String]) {
            var index = 0
            while index < args.count {
                switch args[index] {
                case "--all": all = true
                case "--with-keys": withKeys = true
                case "--stdout": stdout = true
                case "--out":
                    index += 1
                    guard index < args.count, out == nil else { return nil }
                    out = args[index]
                case let other where !other.hasPrefix("-") && tunnel == nil: tunnel = other
                default: return nil
                }
                index += 1
            }
        }
    }

    /// A path as the user meant it from the current folder, without links or `..` left in the name part.
    static func absoluteURL(_ path: String) -> URL {
        URL(fileURLWithPath: path, relativeTo: URL(fileURLWithPath: FileManager.default.currentDirectoryPath)).standardizedFileURL
    }
}
