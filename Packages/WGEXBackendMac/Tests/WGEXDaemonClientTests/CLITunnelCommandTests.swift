// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXDaemonClient
import WGEXDaemonProtocol
import WGEXProfileStore

/// `wgex list`, the tunnel argument (name or UUID), `killswitch`, `export` and `import`, against the daemon test double and
/// a recording stand-in for the running app. The real app is not involved: these pin what the command line asks of it.
@Suite(.timeLimit(.minutes(1)))
private struct CLITunnelCommandTests {
    // MARK: name or UUID

    @Test
    func `a command takes an exact name or a UUID, and refuses a name it cannot place`() async throws {
        let (service, _, _, client) = clientFixture()
        let home = try Sample.tunnel("Home", id: service.id)
        let twinA = try Sample.tunnel("Twin"), twinB = try Sample.tunnel("Twin")
        let core = cli(tunnels: [home, twinA, twinB], client: client)

        _ = await core.run(["up", "Home"])
        _ = await core.run(["up", service.id.uuidString.lowercased()])
        let starts = await service.requests.filter { $0 == .startIntent(profileID: service.id, transport: nil, hasSecrets: false) }
        #expect(starts.count == 2)
        let before = await service.requests.count

        // Exact means exact: no case folding, no prefixes.
        let wrongCase = await core.run(["up", "home"])
        #expect(wrongCase.exitCode == 21)
        #expect(wrongCase.output.hasPrefix("tunnelNotFound"))
        #expect(await core.run(["down", "H"]).exitCode == 21)

        // Two tunnels with one name: refused, both candidates listed, nothing sent to the daemon.
        let ambiguous = await core.run(["on-demand", "Twin", "on"])
        #expect(ambiguous.exitCode == 22)
        #expect(ambiguous.output.contains(twinA.id.uuidString) && ambiguous.output.contains(twinB.id.uuidString))
        let json = await core.run(["boot-intent", "Twin", "on", "--json"])
        let fields = try #require(JSONSerialization.jsonObject(with: Data(json.output.utf8)) as? [String: Any])
        #expect(fields["error"] as? String == "tunnelAmbiguous")
        #expect((fields["candidates"] as? [[String: Any]])?.count == 2)
        #expect(await core.run(["cutover", "start", "Twin", "--confirm-within", "5m"]).exitCode == 22)
        #expect(await service.requests.count == before)

        // A wrong shape stays a usage error, not a lookup.
        #expect(await core.run(["up"]).exitCode == 2)
        await client.disconnect()
    }

    // MARK: list

    @Test
    func `list shows name, UUID, state, kill switch and on-demand`() async throws {
        let (service, _, _, client) = clientFixture()
        let home = try Sample.tunnel("Home", id: service.id, killSwitch: true)
        let work = try Sample.tunnel("Work", killSwitch: false)
        var status = TunnelStatus.idle
        status.activeProfileID = service.id
        status.phase = .active(Generation(rawValue: 1))
        // A measured status keeps the profile it names (the double otherwise answers with its own active one).
        status.measuredAt = Date(); status.measuredAtContinuous = 1
        status.onDemand = OnDemandStatus(
            armedProfileID: work.id, activated: false, network: .wifi, ssid: .known, decision: nil, evaluatedAtContinuous: 1,
        )
        await service.setStatus(status)
        let core = cli(tunnels: [work, home], client: client)

        let text = await core.run(["list"])
        #expect(text.exitCode == 0)
        let lines = text.output.split(separator: "\n").map(String.init)
        try #require(lines.count == 3)
        #expect(lines[0].hasPrefix("NAME") && lines[0].contains("KILL SWITCH") && lines[0].hasSuffix("ON-DEMAND"))
        // Sorted by name; Home is connected with the kill switch on, Work is idle with on-demand armed.
        #expect(lines[1].hasPrefix("Home") && lines[1].contains(home.id.uuidString) && lines[1].contains("connected"))
        #expect(lines[2].hasPrefix("Work") && lines[2].contains("idle"))
        #expect(lines[1].split(separator: " ").filter { !$0.isEmpty }.suffix(2) == ["on", "off"])
        #expect(lines[2].split(separator: " ").filter { !$0.isEmpty }.suffix(2) == ["off", "on"])

        let json = await core.run(["list", "--json"])
        let fields = try #require(JSONSerialization.jsonObject(with: Data(json.output.utf8)) as? [String: Any])
        let rows = try #require(fields["tunnels"] as? [[String: Any]])
        try #require(rows.map { $0["name"] as? String } == ["Home", "Work"])
        #expect(rows[0]["state"] as? String == "connected" && rows[0]["killSwitch"] as? Bool == true)
        #expect(rows[1]["state"] as? String == "idle" && rows[1]["onDemand"] as? Bool == true)
        #expect(fields["daemonReachable"] as? Bool == true)
        await client.disconnect()
    }

    // MARK: the store is only read

    @Test
    func `reading the app's store changes nothing in it`() throws {
        let container = try scratch()
        defer { try? FileManager.default.removeItem(at: container) }
        let profiles = container.appendingPathComponent("profiles", isDirectory: true)
        try FileManager.default.createDirectory(at: profiles, withIntermediateDirectories: true)
        let good = try Sample.tunnel("Good")
        try ProfileDocumentFixture.write(good, to: profiles)
        // An older envelope the app would migrate on load, a damaged file, an unrelated file, and an interrupted write.
        let old = try Sample.tunnel("Old")
        try ProfileDocumentFixture.write(old, to: profiles, schemaVersion: 1)
        try Data("{".utf8).write(to: profiles.appendingPathComponent("\(UUID().uuidString).json"))
        try Data("x".utf8).write(to: profiles.appendingPathComponent("notes.txt"))
        let stale = profiles.appendingPathComponent(".\(UUID().uuidString).tmp")
        try Data("x".utf8).write(to: stale)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 0)], ofItemAtPath: stale.path)
        // The version before the current one has the same fields: it reads before the app has rewritten it.
        try ProfileDocumentFixture.write(Sample.tunnel("Before"), to: profiles, schemaVersion: 3)
        let before = try Self.snapshot(container)

        let reading = try CLITunnelCatalog.directory(container).read()
        #expect(reading.tunnels.map(\.name) == ["Before", "Good"])
        #expect(reading.unreadable == 2)
        // No migration, no clean-up, no new file: the app is the only writer.
        #expect(try Self.snapshot(container) == before)
    }

    @Test
    func `a store that cannot be looked up is an error, a missing one holds no tunnels`() throws {
        let container = try scratch()
        defer { try? FileManager.default.removeItem(at: container) }
        #expect(try CLITunnelCatalog.directory(container).read().tunnels.isEmpty)
        let profiles = container.appendingPathComponent("profiles", isDirectory: true)
        try FileManager.default.createDirectory(at: profiles, withIntermediateDirectories: true)
        try ProfileDocumentFixture.write(Sample.tunnel("Kept"), to: profiles)
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: container.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: container.path) }
        #expect(throws: CocoaError.self) { try CLITunnelCatalog.directory(container).read() }
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: container.path)
        #expect(try CLITunnelCatalog.directory(container).read().tunnels.map(\.name) == ["Kept"])
    }

    private static func snapshot(_ root: URL) throws -> [String: Data] {
        var result: [String: Data] = [:]
        for case let url as URL in FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) ?? NSEnumerator() {
            var isFolder: ObjCBool = false
            FileManager.default.fileExists(atPath: url.path, isDirectory: &isFolder)
            result[url.path] = isFolder.boolValue ? Data() : try Data(contentsOf: url)
        }
        return result
    }

    // MARK: kill switch

    @Test
    func `kill switch is changed by the app, and what the command reports is what is stored`() async throws {
        let (service, _, _, client) = clientFixture()
        let stored = try Mutex([Sample.tunnel("Home", id: service.id, killSwitch: false)])
        let catalog = CLITunnelCatalog { CLITunnelReading(tunnels: stored.withLock { $0 }) }
        let app = AppDouble()
        // An honest app saves before it answers.
        app.answer { request in
            stored.withLock { $0[0].protection.killSwitch = request.enabled ?? false }
            return CLIAppResponse(id: request.id, status: .done)
        }
        let linked = cli(app: app, client: client, catalog: catalog)

        let done = await linked.run(["killswitch", "Home", "on"])
        #expect(done.exitCode == 0 && done.output.contains("turned on by the running WGEX app"))
        #expect(app.requests.count == 1)
        let request = try #require(app.requests.first)
        #expect(request.action == .setKillSwitch && request.profileID == service.id && request.enabled == true)

        // Already in that state: nothing is asked of the app, so nobody is prompted for nothing.
        #expect(await linked.run(["killswitch", service.id.uuidString, "on"]).output.contains("already on"))
        #expect(app.requests.count == 1)

        // Off says plainly that the prompt in the app was approved by a person there.
        let off = await linked.run(["killswitch", "Home", "off"])
        #expect(off.exitCode == 0 && off.output.contains("after the prompt there was approved"))

        // A "done" that is not true: any program of the user can write an answer file. The stored state decides.
        app.answer { CLIAppResponse(id: $0.id, status: .done) }
        let forged = await linked.run(["killswitch", "Home", "on"])
        #expect(forged.exitCode == 25 && forged.output.hasPrefix("answerMismatch"))
        #expect(stored.withLock { !$0[0].protection.killSwitch })

        app.answer { CLIAppResponse(id: $0.id, status: .declined) }
        let declined = await linked.run(["killswitch", "Home", "on"])
        #expect(declined.exitCode == 10 && declined.output == "declined: nothing changed\n")
        app.answer { CLIAppResponse(id: $0.id, status: .declinedRecently) }
        #expect(await linked.run(["killswitch", "Home", "on"]).output.hasPrefix("declinedRecently"))
        app.answer { CLIAppResponse(id: $0.id, status: .busy) }
        #expect(await linked.run(["killswitch", "Home", "on"]).exitCode == 25)
        // An answer of a kind this command never asked for is not taken as success.
        app.answer { CLIAppResponse(id: $0.id, status: .opened) }
        #expect(await linked.run(["killswitch", "Home", "on"]).output.hasPrefix("unexpectedAnswer"))

        // No app: said plainly, with the code the other commands use for it.
        app.setRunning(false)
        let away = await linked.run(["killswitch", "Home", "on", "--json"])
        #expect(away.exitCode == 3 && away.output.contains("appNotRunning"))
        #expect(await linked.run(["killswitch", "Home", "maybe"]).exitCode == 2)
        #expect(await linked.run(["killswitch", "Nobody", "on"]).exitCode == 21)
        await client.disconnect()
    }

    // MARK: import

    @Test
    func `import reviews a file with the app's rules and hands it to the app`() async throws {
        let folder = try scratch()
        defer { try? FileManager.default.removeItem(at: folder) }
        let (_, _, _, client) = clientFixture()
        let taken = try Sample.tunnel("Taken", conf: Sample.conf(key: Sample.key(3)))
        let app = AppDouble()
        let core = cli(tunnels: [taken], app: app, client: client)
        let file = folder.appendingPathComponent("Office.conf")
        try Data(Sample.conf(dns: false, hook: true).utf8).write(to: file)

        // Dry run: the review, no hand-over, nothing saved.
        let dry = await core.run(["import", file.path, "--dry-run"])
        #expect(dry.exitCode == 0)
        #expect(dry.output.contains("ready: \"Office\""))
        #expect(dry.output.contains("warning:") && dry.output.lowercased().contains("dns"))
        #expect(dry.output.contains("hook") && dry.output.contains("did not run"))
        #expect(dry.output.hasSuffix("dry run: nothing was saved\n"))
        #expect(!dry.output.contains(Sample.privateKey))
        #expect(app.opened.isEmpty)

        // For real: the same review, then the running app gets the file and reviews it itself.
        let sent = await core.run(["import", file.path])
        #expect(sent.exitCode == 0 && sent.output.contains("Nothing is saved until you do"))
        #expect(app.opened == [file.standardizedFileURL])
        let json = await core.run(["import", file.path, "--json", "--dry-run"])
        let fields = try #require(JSONSerialization.jsonObject(with: Data(json.output.utf8)) as? [String: Any])
        #expect(fields["dryRun"] as? Bool == true && fields["ready"] as? Int == 1)

        // Without the app nothing is lost: the review prints, and the command says why it stopped.
        app.setRunning(false)
        let away = await core.run(["import", file.path])
        #expect(away.exitCode == 3 && away.output.contains("ready: \"Office\""))
        #expect(app.opened.count == 1)
        await client.disconnect()
    }

    @Test
    func `import numbers a name in use, notes a key in use, and names what it cannot read`() async throws {
        let folder = try scratch()
        defer { try? FileManager.default.removeItem(at: folder) }
        let (_, _, _, client) = clientFixture()
        let sameKey = try Sample.tunnel("Existing")
        let sameName = try Sample.tunnel("Clash", conf: Sample.conf(key: Sample.key(3)))
        let app = AppDouble()
        let core = cli(tunnels: [sameKey, sameName], app: app, client: client)

        // The key of "Existing" is in use elsewhere: like the app's review, a warning and a note, still addable.
        let sharedKey = folder.appendingPathComponent("Copy.conf")
        try Data(Sample.conf().utf8).write(to: sharedKey)
        let shared = await core.run(["import", sharedKey.path, "--dry-run"])
        #expect(shared.exitCode == 0 && shared.output.contains("ready: \"Copy\""))
        #expect(shared.output.contains("\"Existing\" has the same private key"))

        // A new key under a name that is taken is added with a number, as Add All does.
        let renamed = folder.appendingPathComponent("Clash.conf")
        try Data(Sample.conf(key: Sample.key(4)).utf8).write(to: renamed)
        let numbered = await core.run(["import", renamed.path, "--dry-run"])
        #expect(numbered.exitCode == 0 && numbered.output.contains("added as \"Clash 2\""))

        let missing = await core.run(["import", folder.appendingPathComponent("gone.conf").path])
        #expect(missing.exitCode == 21 && missing.output.hasPrefix("notFound"))
        let junk = folder.appendingPathComponent("junk.conf")
        try Data("not a configuration".utf8).write(to: junk)
        let bad = await core.run(["import", junk.path])
        #expect(bad.exitCode == 24 && bad.output.contains("cannot be added: \"junk\"") && bad.output.contains("error:"))
        #expect(app.opened.isEmpty)
        let huge = folder.appendingPathComponent("huge.conf")
        try Data(count: ParseLimits.default.maximumBytes + 1).write(to: huge)
        let tooLarge = await core.run(["import", huge.path])
        #expect(tooLarge.exitCode == 23 && tooLarge.output.hasPrefix("tooLarge"))
        let notZip = folder.appendingPathComponent("broken.zip")
        try Data("PK-nothing".utf8).write(to: notZip)
        #expect(await core.run(["import", notZip.path]).output.hasPrefix("invalidArchive"))
        #expect(await core.run(["import"]).exitCode == 2)
        #expect(await core.run(["import", "a.conf", "b.conf"]).exitCode == 2)
        await client.disconnect()
    }

    @Test
    func `import names the exclusions a file carries in a comment`() async throws {
        let folder = try scratch()
        defer { try? FileManager.default.removeItem(at: folder) }
        let (_, _, _, client) = clientFixture()
        let file = folder.appendingPathComponent("Office.conf")
        let text = Sample.conf().replacingOccurrences(
            of: "[Interface]\n", with: "[Interface]\n# WGEX-Exclude = 198.51.100.0/24, files.example\n",
        )
        try Data(text.utf8).write(to: file)
        let result = await cli(tunnels: [], client: client).run(["import", file.path, "--dry-run"])
        #expect(result.exitCode == 0)
        #expect(result.output.contains(": Exclusions: 198.51.100.0/24, files.example."))
        await client.disconnect()
    }

    @Test
    func `import offers an unfinished file as ready with a warning and reads UTF-16 with a mark`() async throws {
        let folder = try scratch()
        defer { try? FileManager.default.removeItem(at: folder) }
        let (_, _, _, client) = clientFixture()
        let app = AppDouble()
        let core = cli(tunnels: [], app: app, client: client)

        // No Address: valid, so it is ready (the app adds it as a tunnel to finish) and the warning says what is missing.
        let draft = folder.appendingPathComponent("Draft.conf")
        try Data(Sample.conf().replacingOccurrences(of: "Address = 10.0.0.2/32\n", with: "").utf8).write(to: draft)
        let unfinished = await core.run(["import", draft.path, "--dry-run"])
        #expect(unfinished.exitCode == 0 && unfinished.output.contains("ready: \"Draft\""))
        #expect(unfinished.output.contains("warning: Needs an address before it can connect."))

        // What a PowerShell redirect writes: UTF-16 little-endian with a byte-order mark.
        let wide = folder.appendingPathComponent("Wide.conf")
        try (Data([0xFF, 0xFE]) + #require(Sample.conf().data(using: .utf16LittleEndian))).write(to: wide)
        let read = await core.run(["import", wide.path, "--dry-run"])
        #expect(read.exitCode == 0 && read.output.contains("ready: \"Wide\""))

        // Without a mark it is refused, and the message says what to do.
        let unmarked = folder.appendingPathComponent("Plain.conf")
        try #require(Sample.conf().data(using: .utf16LittleEndian)).write(to: unmarked)
        let refused = await core.run(["import", unmarked.path])
        #expect(refused.exitCode == 24 && refused.output.contains("This file is not UTF-8 text"))
        #expect(app.opened.isEmpty)
        await client.disconnect()
    }
}

private extension CLITunnelCommandTests {
    @Test
    func `list calls on-demand unknown while the service cannot answer`() async throws {
        let (service, _, transport, client) = clientFixture()
        let home = try Sample.tunnel("Home", id: service.id, killSwitch: true)
        _ = try await client.connect()
        await transport.override(.error(.disconnected))
        let core = cli(tunnels: [home], client: client)

        let text = await core.run(["list"])
        let row = try #require(text.output.split(separator: "\n").dropFirst().first)
        #expect(row.split(separator: " ").suffix(3) == ["unknown", "on", "unknown"])
        let json = await core.run(["list", "--json"])
        let fields = try #require(JSONSerialization.jsonObject(with: Data(json.output.utf8)) as? [String: Any])
        #expect(fields["daemonReachable"] as? Bool == false)

        await transport.override(nil)
        let answered = await core.run(["list"])
        let measured = try #require(answered.output.split(separator: "\n").dropFirst().first)
        #expect(measured.split(separator: " ").last == "off")
        await client.disconnect()
    }

    @Test(arguments: [["export", "Home"], ["killswitch", "Home", "off"]])
    func `a named export or unchanged kill switch resolves and loads from one reading`(_ arguments: [String]) async throws {
        let (_, _, _, client) = clientFixture()
        let first = try Sample.tunnel("Home"), renamed = try Sample.tunnel("Work", id: first.id)
        let other = try Sample.tunnel("Home")
        let reads = Mutex(0)
        let catalog = CLITunnelCatalog {
            let count = reads.withLock { $0 += 1; return $0 }
            return CLITunnelReading(tunnels: count == 1 ? [first] : [renamed, other])
        }
        let result = await cli(client: client, catalog: catalog).run(arguments + ["--json"])
        #expect(result.exitCode == 0)
        #expect(result.output.contains(first.id.uuidString))
        #expect(reads.withLock { $0 } == 1)
        await client.disconnect()
    }

    @Test
    func `import does not promise Replace for an unfinished file that matches a complete tunnel`() async throws {
        let folder = try scratch()
        defer { try? FileManager.default.removeItem(at: folder) }
        let (_, _, _, client) = clientFixture()
        let core = try cli(tunnels: [Sample.tunnel("Draft")], client: client)
        let draft = folder.appendingPathComponent("Draft.conf")

        try Data(Sample.conf().replacingOccurrences(of: "Address = 10.0.0.2/32\n", with: "").utf8).write(to: draft)
        let unfinished = await core.run(["import", draft.path, "--dry-run"])
        #expect(unfinished.output.contains("the app only adds it as a new tunnel"))
        #expect(!unfinished.output.contains("Replace"))

        try Data(Sample.conf().utf8).write(to: draft)
        let complete = await core.run(["import", draft.path, "--dry-run"])
        #expect(complete.output.contains("the app offers Replace or Add as a new tunnel"))
        await client.disconnect()
    }
}
