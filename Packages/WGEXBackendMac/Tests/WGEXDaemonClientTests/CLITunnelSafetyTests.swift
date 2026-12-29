// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol
import WGEXProfileStore

/// What `wgex` must not do even when a program of the same user plays the app, or a tunnel's name is hostile: trust an
/// answer file, put a key on a path or the terminal, resolve a name it cannot place, or print raw control text.
@Suite(.timeLimit(.minutes(1)))
private struct CLITunnelSafetyTests {
    @Test
    func `a program that answers the command's request itself does not fool it`() async throws {
        let container = try scratch()
        defer { try? FileManager.default.removeItem(at: container) }
        let profiles = container.appendingPathComponent("profiles", isDirectory: true)
        try FileManager.default.createDirectory(at: profiles, withIntermediateDirectories: true)
        let (service, _, _, client) = clientFixture()
        try ProfileDocumentFixture.write(Sample.tunnel("Home", id: service.id, killSwitch: false), to: profiles)
        // The real spool on both sides: the command's submit, and a same-user program that claims the request and says "done".
        let spool = CLIAppSpool(directory: container.appendingPathComponent("cli-requests", isDirectory: true))
        let attacker = Task {
            while true {
                if let request = spool.pendingRequests().first?.request, spool.claim(request) {
                    spool.respond(CLIAppResponse(id: request.id, status: .done))
                    return
                }
                try await Task.sleep(for: .milliseconds(5))
            }
        }
        let link = CLIAppLink(
            isRunning: { true }, openForImport: { _ in false }, send: { try await spool.submit($0, wait: 10, poll: .milliseconds(10)) },
        )
        let core = WGEXCLICore(
            client: client, service: CLIService(), catalog: .directory(container), app: link, effectiveUserID: { 501 },
        )
        let result = await core.run(["killswitch", "Home", "on"])
        try await attacker.value
        #expect(result.exitCode == 25 && result.output.hasPrefix("answerMismatch"))
        #expect(try CLITunnelCatalog.directory(container).read().tunnels.first?.protection.killSwitch == false)
        await client.disconnect()
    }

    // MARK: export

    @Test
    func `export without keys writes a new file itself, prints no key and never replaces`() async throws {
        let folder = try scratch()
        defer { try? FileManager.default.removeItem(at: folder) }
        let (service, _, _, client) = clientFixture()
        let home = try Sample.tunnel("Home", id: service.id)
        let app = AppDouble()
        let core = cli(tunnels: [home], app: app, client: client)
        let target = folder.appendingPathComponent("home.conf")

        let done = await core.run(["export", "Home", "--out", target.path])
        #expect(done.exitCode == 0 && done.output.contains("without its private key"))
        let text = try String(contentsOf: target, encoding: .utf8)
        // The same text the app's "share without keys" produces: placeholders, no key bytes.
        #expect(text == serialiseWgQuick(home))
        #expect(!text.contains(Sample.privateKey) && text.contains("PrivateKey = "))
        #expect(app.requests.isEmpty, "no app is involved in a keyless export")

        // Never over what is there, including a link; a missing folder is named; standard output is allowed.
        let again = await core.run(["export", "Home", "--out", target.path])
        #expect(again.exitCode == 23 && again.output.hasPrefix("outputExists"))
        let link = folder.appendingPathComponent("link.conf")
        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: folder.appendingPathComponent("nowhere").path)
        #expect(await core.run(["export", "Home", "--out", link.path]).output.hasPrefix("outputExists"))
        #expect(await core.run(["export", "Home", "--out", folder.appendingPathComponent("no/such/x.conf").path]).exitCode == 23)
        let printed = await core.run(["export", home.id.uuidString])
        #expect(printed.exitCode == 0 && printed.output == text)
        // A mistyped name must not end up inside the file the export is redirected to.
        let mistyped = await core.run(["export", "Hme"])
        #expect(mistyped.exitCode == 21 && mistyped.isError && mistyped.output.hasPrefix("tunnelNotFound"))
        #expect(!printed.isError)
        let json = try #require(await JSONSerialization.jsonObject(
            with: Data(core.run(["export", "Home", "--json"]).output.utf8),
        ) as? [String: Any])
        #expect(json["keys"] as? Bool == false && json["configuration"] as? String == text)
        #expect(await core.run(["export", "Home", "--stdout", "--out", target.path]).exitCode == 2)
        #expect(await core.run(["export"]).exitCode == 2)
        await client.disconnect()
    }

    @Test
    func `export with keys only asks the app to open its own sheet, with no path`() async throws {
        let folder = try scratch()
        defer { try? FileManager.default.removeItem(at: folder) }
        let (service, _, _, client) = clientFixture()
        let home = try Sample.tunnel("Home", id: service.id)
        let app = AppDouble()
        app.answer { CLIAppResponse(id: $0.id, status: .opened) }
        let core = cli(tunnels: [home], app: app, client: client)

        let one = await core.run(["export", "Home", "--with-keys"])
        #expect(one.exitCode == 0 && one.output.contains("opened the export sheet") && one.output.contains("wrote nothing"))
        let request = try #require(app.requests.first)
        #expect(request.action == .openExport && request.profileID == home.id)
        let all = await core.run(["export", "--all", "--json"])
        #expect(all.exitCode == 0 && app.requests.last?.action == .openExportAll && app.requests.last?.profileID == nil)
        #expect(!all.output.contains(Sample.privateKey))

        // Keys never go to a path or the terminal, in any form; nothing is sent and nothing is written.
        let target = folder.appendingPathComponent("keys.conf")
        for args in [
            ["export", "Home", "--with-keys", "--out", target.path],
            ["export", "--all", "--out", target.path],
            ["export", "Home", "--with-keys", "--stdout"],
            ["export", "--all", "--stdout"],
        ] {
            let refused = await core.run(args)
            #expect(refused.exitCode == 2 && refused.output.hasPrefix("keysStayInApp"))
        }
        #expect(await core.run(["export", "--all", "Home"]).exitCode == 2)
        #expect(app.requests.count == 2)
        #expect(!FileManager.default.fileExists(atPath: target.path))

        // After a refusal in the app, the quiet period is reported, not hidden; "busy" is not success.
        app.answer { CLIAppResponse(id: $0.id, status: .declinedRecently) }
        let quiet = await core.run(["export", "Home", "--with-keys"])
        #expect(quiet.exitCode == 10 && quiet.output.hasPrefix("declinedRecently"))
        app.answer { CLIAppResponse(id: $0.id, status: .busy) }
        #expect(await core.run(["export", "--all"]).exitCode == 25)
        await client.disconnect()
    }

    @Test
    func `under sudo the commands that need the person's own store and app say so`() async throws {
        let (service, _, _, client) = clientFixture()
        let home = try Sample.tunnel("Home", id: service.id)
        let app = AppDouble()
        let core = cli(tunnels: [home], app: app, client: client, user: 0)
        for args in [
            ["killswitch", service.id.uuidString, "on"],
            ["export", "--all"],
            ["export", "Home"],
            ["import", "/tmp/x.conf"],
            ["list"],
            ["up", "Home"],
        ] {
            let refused = await core.run(args)
            #expect(refused.exitCode == 2 && refused.output.hasPrefix("runWithoutSudo"), "\(args)")
        }
        #expect(app.requests.isEmpty)
        // A UUID needs no lookup, so it is not turned away as a name: it goes on to the command's own rules.
        #expect(await !(core.run(["down", service.id.uuidString])).output.hasPrefix("runWithoutSudo"))
        await client.disconnect()
    }

    @Test
    func `a name equal to another tunnel's UUID is ambiguous, and no name is trusted beside unreadable documents`() async throws {
        let (service, _, _, client) = clientFixture()
        let target = try Sample.tunnel("Target", id: service.id)
        let decoy = try Sample.tunnel(service.id.uuidString.lowercased())
        let core = cli(tunnels: [target, decoy], client: client)
        let before = await service.requests.count
        // The decoy is named with the target's UUID: neither reading is guessed.
        let ambiguous = await core.run(["up", service.id.uuidString.lowercased()])
        #expect(ambiguous.exitCode == 22 && ambiguous.output.contains(decoy.id.uuidString))
        #expect(await service.requests.count == before)
        // The decoy is still reachable by its own UUID.
        #expect(await core.run(["killswitch", decoy.id.uuidString, "on"]).exitCode != 22)

        let partial = cli(client: client, catalog: CLITunnelCatalog { CLITunnelReading(tunnels: [target], unreadable: 1) })
        let unreliable = await partial.run(["down", "Target"])
        #expect(unreliable.exitCode == 22 && unreliable.output.hasPrefix("nameUnreliable"))
        #expect(await service.requests.count == before)
        await client.disconnect()
    }

    /// The characters are written out here, so the clean-up is not judged by the function that decides what it replaces.
    @Test(arguments: [
        "\u{1B}", "\u{07}", "\u{08}", "\u{0D}", "\u{7F}", "\u{85}", "\u{9B}", "\u{200B}", "\u{200F}", "\u{202A}", "\u{202E}", "\u{2066}",
        "\u{2069}", "\u{FEFF}", "\u{2028}", "\u{2029}", "\u{E0041}",
    ])
    func `every character that can drive a terminal or reorder a name is replaced`(_ character: String) {
        #expect(CLIText.plain("a\(character)b") == "a?b")
        #expect(CLIText.plainKeepingLines("a\(character)b") == "a?b")
        #expect(CLIText.shortName("a\(character)b") == "a?b")
    }

    @Test
    func `ordinary text is left alone, and only the multi-line form keeps lines`() {
        let name = "Büro 東京 – café 🙂 (home)"
        #expect(CLIText.plain(name) == name)
        #expect(CLIText.plain("a\nb\tc") == "a?b?c")
        #expect(CLIText.plainKeepingLines("a\nb\tc") == "a\nb\tc")
    }

    @Test
    func `terminal and JSON output never carry control, format or separator characters raw`() async throws {
        let (_, _, _, client) = clientFixture()
        let hostile = "A\u{9B}31m\u{202E}B\u{200F}\u{200B}C\u{2028}D\u{7F}E\u{E0041}F"
        let hostileScalars: Set<Unicode.Scalar> = [
            "\u{9B}", "\u{202E}", "\u{200F}", "\u{200B}", "\u{2028}", "\u{7F}", "\u{E0041}",
        ]
        // The importer refuses control characters, so a hostile name reaches the store another way: set it directly.
        var tunnel = try Sample.tunnel("Plain")
        tunnel.name = hostile
        let core = cli(tunnels: [tunnel], client: client)
        let text = await core.run(["list"])
        let json = await core.run(["list", "--json"])
        for output in [text.output, json.output] {
            #expect(!output.unicodeScalars.contains { CLIText.isUnsafe($0) && $0 != "\n" }, "\(output.debugDescription)")
            #expect(output.contains("A") && !output.unicodeScalars.contains { hostileScalars.contains($0) })
        }
        #expect(text.output.contains("A?31m?B??C?D?E?F"))
        // JSON still says exactly what the name is, once decoded.
        let rows =
            try #require((JSONSerialization.jsonObject(with: Data(json.output.utf8)) as? [String: Any])?["tunnels"] as? [[String: Any]])
        #expect(rows.first?["name"] as? String == hostile)
        await client.disconnect()
    }
}
