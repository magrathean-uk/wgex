// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXDaemonCore
import WGEXDaemonProtocol
@testable import WGEXDiagnostics

/// Support-scenario checks through the real daemon adapter, bundle builder and ZIP writer. Every private marker is synthetic.
private struct ExportScenarioTests {
    struct Line: Decodable {
        let time: String
        let date: Int64
        let category: String
        let message: String
    }

    struct Manifest: Decodable {
        let partial: Bool
        let notes: [String]
        let omittedLogLines: Int
        let collectorStartedAt: String?
    }

    enum Marker {
        static let endpoint = "marker-endpoint.example.test"
        static let name = "Marker Profile Name"
        static let hook = "marker-hook-text --flag"
        static let peerKey = Data((0 ..< 32).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ 11) }).base64EncodedString()
        static let privateKey = Data((0 ..< 32).map { UInt8(truncatingIfNeeded: $0 &* 5 &+ 3) }).base64EncodedString()
        static var all: [String] { [endpoint, name, hook, peerKey, privateKey] }
    }

    static let base = Date(timeIntervalSince1970: 1_700_000_000)

    static func profile() throws -> TunnelProfile {
        var profile = TunnelProfile(name: Marker.name)
        profile.peers = try [PeerConfiguration(
            publicKey: PublicKey(rawValue: #require(Data(base64Encoded: Marker.peerKey))),
            hasPresharedKey: false,
            allowedIPs: [IPAddressRange("0.0.0.0/0")],
            endpoint: Endpoint("\(Marker.endpoint):51820"),
        )]
        profile.hooks = [HookLine(phase: .postUp, text: Marker.hook, classification: HookClassification(category: .notConvertible))]
        return profile
    }

    static func status(_ phase: TunnelPhase, _ protection: ProtectionState) -> DaemonServiceEvent {
        let status = TunnelStatus(phase: phase, protection: protection, transport: nil, health: .idle, recentEvents: [])
        return DaemonServiceEvent(event: .status(status), profileID: nil, ownerUID: 501)
    }

    static func export(
        _ adapter: DaemonDiagnosticsAdapter, since: Date? = nil,
    ) async throws -> (archive: Data, lines: [Line], manifest: Manifest) {
        let bundle = try await adapter.bundle(.init(includeLogs: true, since: since, profileIDs: []), visibleProfileIDs: [])
        let entries = try ZIPInspection.entries(bundle.archive)
        let lines = try JSONDecoder().decode([Line].self, from: #require(entries["logs/process-0.json"]))
        let manifest = try JSONDecoder().decode(Manifest.self, from: #require(entries["manifest.json"]))
        return (bundle.archive, lines, manifest)
    }

    static func assertClean(_ archive: Data) {
        let text = String(decoding: archive, as: UTF8.self)
        for marker in Marker.all {
            #expect(!text.contains(marker))
        }
    }

    // MARK: Failed connection

    @Test
    func `a failed connection reads as a sentence with phase, reason and the engine's own lines`() async throws {
        let adapter = DaemonDiagnosticsAdapter()
        try adapter.register(Self.profile())
        _ = await adapter.record(Self.status(.idle, .unprotected))
        adapter.recordEngine(
            "Handshake did not complete to \(Marker.endpoint):51820 peer \(Marker.peerKey)",
            date: Self.base,
            profileID: nil,
        )
        adapter.recordEngine("private_key=\(Marker.privateKey) PostUp \(Marker.hook)", date: Self.base + 1, profileID: nil)
        let failed = Self.status(.failed(.timedOut, blockedByPolicy: true, needsSecrets: false), .blocked)
        let line = try #require(await adapter.record(failed))
        #expect(line.message == "Tunnel status changed: failed, reason timed out, traffic blocked by policy, protection blocked")

        let result = try await Self.export(adapter)
        #expect(result.lines.count == 4)
        #expect(Set(result.lines.map(\.category)) == ["daemon", "engine"])
        #expect(result.lines.last?.message.contains("reason timed out") == true)
        #expect(result.lines.map(\.date) == result.lines.map(\.date).sorted())
        for entry in result.lines {
            // A readable UTC time that agrees with the millisecond value beside it.
            let parsed = try Date(entry.time, strategy: Date.ISO8601FormatStyle(includingFractionalSeconds: true, timeZone: .gmt))
            #expect(Int64((parsed.timeIntervalSince1970 * 1000).rounded()) == entry.date)
        }
        #expect(result.manifest.partial == false)
        Self.assertClean(result.archive)
    }

    // MARK: Hook output

    @Test
    func `what a hook printed is on the Log page and never in an export`() async throws {
        let adapter = DaemonDiagnosticsAdapter()
        adapter.recordEngine("PostUp hook 1 of 1 started", date: Self.base, profileID: nil)
        adapter.recordHookOutput("PostUp: password marker-hook-output", date: Self.base + 1, profileID: nil)
        adapter.recordEngine("PostUp hook 1 finished", date: Self.base + 2, profileID: nil)
        let shown = try await adapter.logs(since: nil, limit: 512, visibleProfileIDs: [])
        #expect(shown.map(\.category) == ["engine", "hook", "engine"])
        #expect(shown[1].message.contains("marker-hook-output"))
        let result = try await Self.export(adapter)
        #expect(result.lines.map(\.message) == ["PostUp hook 1 of 1 started", "PostUp hook 1 finished"])
        #expect(!String(decoding: result.archive, as: UTF8.self).contains("marker-hook-output"))
        #expect(!result.manifest.partial)
    }

    // MARK: Daemon outage

    @Test
    func `a daemon outage is recorded in words, and error text is readable`() async throws {
        let adapter = DaemonDiagnosticsAdapter()
        _ = await adapter.record(Self.status(.failed(.backendUnavailable, blockedByPolicy: false, needsSecrets: false), .unknown))
        var unreported = TunnelStatus.unreported
        unreported.reportingUnavailable = true
        _ = await adapter.record(DaemonServiceEvent(event: .status(unreported), profileID: nil, ownerUID: 501))
        let messages = try await Self.export(adapter).lines.map(\.message)
        #expect(messages.count == 2)
        #expect(messages[0].contains("reason background service unavailable"))
        #expect(messages[1].hasSuffix("reporting unavailable"))

        #expect(DiagnosticsError.sectionUnavailable.localizedDescription == "Part of the system information could not be collected.")
        for error in [DiagnosticsError.sizeLimit, .encodingFailed, .cancelled] {
            #expect(!error.localizedDescription.isEmpty)
            #expect(!error.localizedDescription.contains("DiagnosticsError"))
        }
    }

    // MARK: Rotation

    @Test
    func `the daemon bound keeps the newest lines and the manifest says older ones were left out`() async throws {
        let adapter = DaemonDiagnosticsAdapter()
        for index in 0 ..< 600 {
            adapter.recordEngine("engine line \(index)", date: Self.base + Double(index), profileID: nil)
        }
        let result = try await Self.export(adapter)
        #expect(result.lines.count == 512)
        #expect(result.lines.first?.message == "engine line 88")
        #expect(result.lines.last?.message == "engine line 599")
        #expect(result.manifest.partial)
        #expect(result.manifest.omittedLogLines == 88)
        #expect(result.manifest.notes == ["logs: 88 oldest log lines were left out to stay within the size limit"])
    }

    @Test
    func `a bundle limit drops the oldest log lines, labels the result and keeps the newest line`() throws {
        let ring = LogRing()
        for index in 0 ..< 400 {
            ring.append("line \(index) " + String(repeating: "x", count: 100), category: .engine, date: Self.base + Double(index))
        }
        let builder = DiagnosticsBundleBuilder(redactor: Redactor(), maximumBytes: 40000)
        let bundle = try builder.build(rings: [ring], createdAt: Self.base)
        let entries = try ZIPInspection.entries(bundle.archive)
        let lines = try JSONDecoder().decode([Line].self, from: #require(entries["logs/process-0.json"]))
        let manifest = try JSONDecoder().decode(Manifest.self, from: #require(entries["manifest.json"]))
        #expect(bundle.archive.count <= 40000)
        #expect(lines.last?.message.hasPrefix("line 399 ") == true)
        #expect(manifest.partial)
        #expect(manifest.omittedLogLines + lines.count == 400)
        #expect(manifest.omittedLogLines > 0)
    }

    @Test
    func `a shared log rotates by whole lines, stays in time order and holds no leftover files`() throws {
        let directory = try Self.directory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let redactor = Redactor(exactMatches: [Marker.endpoint])
        let app = SharedLogFile(directory: directory, capBytes: 4000, redactor: redactor)
        let tunnel = SharedLogFile(directory: directory, capBytes: 4000, redactor: redactor)
        for index in 0 ..< 120 {
            let writer = index.isMultiple(of: 2) ? app : tunnel
            writer.append(
                "event \(index) \(Marker.endpoint) " + String(repeating: "y", count: 60),
                process: index.isMultiple(of: 2) ? .app : .tunnel,
                date: Self.base + Double(index),
            )
        }
        let snapshot = app.snapshot()
        #expect(snapshot.readable && snapshot.skippedLines == 0)
        let numbers = snapshot.entries.compactMap { Int($0.message.split(separator: " ")[1]) }
        #expect(numbers.last == 119)
        #expect(numbers == numbers.sorted() && numbers.count < 120)
        #expect(numbers == Array((numbers.first ?? 0) ... 119))
        let text = String(decoding: app.export(now: Self.base + 500), as: UTF8.self)
        #expect(!text.contains("PARTIAL"))
        #expect(!text.contains(Marker.endpoint))
        #expect(text.contains("2023-11-14T22:15:19.000Z"))
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted() == ["wgex-shared.log", "wgex-shared.log.lock"])
    }

    // MARK: Simultaneous writes

    @Test
    func `simultaneous engine lines, status events and exports yield complete archives`() async throws {
        let adapter = DaemonDiagnosticsAdapter()
        try adapter.register(Self.profile())
        let archives = await withTaskGroup(of: Data?.self) { group in
            for writer in 0 ..< 4 {
                group.addTask {
                    for index in 0 ..< 100 {
                        adapter.recordEngine("w\(writer) n\(index) \(Marker.endpoint)", date: Self.base + Double(index), profileID: nil)
                    }
                    return nil
                }
            }
            for _ in 0 ..< 3 {
                group
                    .addTask {
                        try? await adapter.bundle(.init(includeLogs: true, since: nil, profileIDs: []), visibleProfileIDs: []).archive
                    }
            }
            var collected: [Data] = []
            for await item in group {
                if let item { collected.append(item) }
            }
            return collected
        }
        #expect(archives.count == 3)
        for archive in archives {
            let entries = try ZIPInspection.entries(archive)
            let lines = try JSONDecoder().decode([Line].self, from: #require(entries["logs/process-0.json"]))
            #expect(lines.allSatisfy { $0.message.hasSuffix("<redacted>") || !$0.message.contains(Marker.endpoint) })
            Self.assertClean(archive)
        }
        let final = try await Self.export(adapter)
        #expect(final.lines.count == 400)
        for writer in 0 ..< 4 {
            #expect(final.lines.filter { $0.message.hasPrefix("w\(writer) ") }.count == 100)
        }
    }

    @Test
    func `two shared log writers and a reader never see a torn line`() async throws {
        let directory = try Self.directory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let app = SharedLogFile(directory: directory), tunnel = SharedLogFile(directory: directory)
        let reads = await withTaskGroup(of: [SharedLogFile.Snapshot].self) { group in
            group.addTask { for index in 0 ..< 100 { app.append("a\(index)", process: .app, date: Self.base + Double(index)) }; return [] }
            group
                .addTask {
                    for index in 0 ..< 100 { tunnel.append("t\(index)", process: .tunnel, date: Self.base + Double(index)) }; return []
                }
            group.addTask { (0 ..< 40).map { _ in app.snapshot() } }
            var all: [SharedLogFile.Snapshot] = []
            for await item in group { all += item }
            return all
        }
        #expect(reads.allSatisfy { $0.readable && $0.skippedLines == 0 })
        #expect(app.snapshot().entries.count == 200)
        #expect(!String(decoding: app.export(), as: UTF8.self).contains("PARTIAL"))
    }

    // MARK: Cancellation

    @Test(.timeLimit(.minutes(1)))
    func `a cancelled export throws, leaves the adapter usable and later exports are complete`() async throws {
        let calls = Mutex(0)
        let (entered, signal) = AsyncStream<Void>.makeStream()
        // The first collection waits to be cancelled; later ones answer.
        let adapter = DaemonDiagnosticsAdapter(sections: {
            let call = calls.withLock { $0 += 1; return $0 }
            if call == 1 {
                signal.yield()
                try await Task.sleep(for: .seconds(60))
            }
            return [DiagnosticsSection(kind: .routes, text: "synthetic route table")]
        })
        adapter.recordEngine("before cancel", date: Self.base, profileID: nil)
        let task = Task { try await adapter.bundle(.init(includeLogs: true, since: nil, profileIDs: []), visibleProfileIDs: []) }
        var reached = entered.makeAsyncIterator()
        _ = await reached.next()
        task.cancel()
        await #expect(throws: CancellationError.self) { _ = try await task.value }

        adapter.recordEngine("after cancel", date: Self.base + 1, profileID: nil)
        let result = try await Self.export(adapter)
        #expect(result.lines.map(\.message) == ["before cancel", "after cancel"])
        let routes = try ZIPInspection.entries(result.archive).filter { $0.key.contains("-routes-") }
        #expect(routes.values.map { String(decoding: $0, as: UTF8.self) }.first?.contains("synthetic route table") == true)
        #expect(!result.manifest.partial)
    }

    @Test
    func `the builder stops with a readable cancellation instead of returning a partial archive`() async {
        let ring = LogRing()
        ring.append("line", category: .app)
        let task = Task { () -> DiagnosticsError? in
            while !Task.isCancelled { await Task.yield() }
            do throws(DiagnosticsError) { _ = try DiagnosticsBundleBuilder(redactor: Redactor()).build(rings: [ring]); return nil } catch {
                return error
            }
        }
        task.cancel()
        #expect(await task.value == .cancelled)
    }

    // MARK: Restart
}

private extension ExportScenarioTests {
    @Test
    func `after a restart the archive holds only new lines and names when the collector started`() async throws {
        let first = DaemonDiagnosticsAdapter(startedAt: Self.base)
        first.recordEngine("before restart", date: Self.base + 1, profileID: nil)
        #expect(try await Self.export(first).lines.map(\.message) == ["before restart"])

        let restarted = DaemonDiagnosticsAdapter(startedAt: Self.base + 60)
        restarted.recordEngine("after restart", date: Self.base + 61, profileID: nil)
        let result = try await Self.export(restarted)
        #expect(result.lines.map(\.message) == ["after restart"])
        #expect(result.manifest.collectorStartedAt == "2023-11-14T22:14:20.000Z")
    }

    @Test(arguments: [
        Data("17000000010".utf8),
        Data("1700000001000\tapp".utf8),
        Data("1700000001000\tapp\t".utf8),
        Data("1700000001000\tapp\tTorn".utf8),
        Data("1700000001000\tapp\tTorn ".utf8) + Data([0xC3]),
    ])
    func `a restarted shared log keeps earlier lines and labels a torn line left by a crash`(fragment: Data) throws {
        let directory = try Self.directory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let before = SharedLogFile(directory: directory)
        before.append("App session started", process: .app, date: Self.base)
        let handle = try FileHandle(forWritingTo: before.url)
        try handle.seekToEnd()
        try handle.write(contentsOf: fragment)
        try handle.close()
        #expect(before.snapshot().skippedLines == 1)
        #expect(before.read().map(\.message) == ["App session started"])

        let after = SharedLogFile(directory: directory)
        after.append("App session started", process: .app, date: Self.base + 60)
        let text = String(decoding: after.export(now: Self.base + 120), as: UTF8.self)
        #expect(text.contains("# PARTIAL: 1 unreadable line was left out\n"))
        #expect(after.read().map(\.message) == ["App session started", "App session started"])
        #expect(text.contains("2023-11-14T22:13:20.000Z [app] App session started\n"))
        #expect(text.contains("2023-11-14T22:14:20.000Z [app] App session started\n"))
    }

    // MARK: Unavailable log access and low space

    @Test
    func `an unreadable shared log is labelled partial and a missing one is not`() throws {
        let directory = try Self.directory()
        defer { chmod(directory.path, 0o700); try? FileManager.default.removeItem(at: directory) }
        let log = SharedLogFile(directory: directory)
        #expect(!String(decoding: log.export(), as: UTF8.self).contains("PARTIAL"))
        log.append("kept", process: .app, date: Self.base)

        chmod(log.url.path, 0o000)
        let denied = log.snapshot()
        #expect(!denied.readable && denied.entries.isEmpty)
        #expect(String(decoding: log.export(), as: UTF8.self).contains("# PARTIAL: the log file could not be read"))
        chmod(log.url.path, 0o600)
        #expect(log.snapshot().entries.map(\.message) == ["kept"])

        // A directory that cannot take a lock file still lets an existing log be read.
        let lock = directory.appending(path: "wgex-shared.log.lock")
        try FileManager.default.removeItem(at: lock)
        chmod(directory.path, 0o500)
        let locked = log.snapshot()
        #expect(!FileManager.default.fileExists(atPath: lock.path))
        #expect(locked.readable && locked.entries.map(\.message) == ["kept"])
    }

    @Test
    func `a full disk fails the append, and a failed eviction keeps the log and no temporary file`() throws {
        let directory = try Self.directory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let attempts = Mutex(0)
        let full = SharedLogFile(directory: directory, write: { _, _, _ in
            attempts.withLock { $0 += 1 }
            errno = ENOSPC
            return -1
        })
        #expect(full.append("x", process: .app) == false)
        #expect(attempts.withLock { $0 } == 1)

        // Two lines fit under the smallest cap. The third is written, and the rewrite that eviction makes then fails.
        let text = String(repeating: "word ", count: 200)
        let log = SharedLogFile(directory: directory, capBytes: 0)
        #expect(log.append(text, process: .app, date: Self.base))
        #expect(log.append(text, process: .app, date: Self.base + 1))
        let writes = Mutex(0)
        let filling = SharedLogFile(directory: directory, capBytes: 0, write: { descriptor, bytes, count in
            guard writes.withLock({ $0 += 1; return $0 }) == 1 else {
                errno = ENOSPC
                return -1
            }
            return Darwin.write(descriptor, bytes, count)
        })
        #expect(filling.append(text, process: .app, date: Self.base + 2))
        #expect(writes.withLock { $0 } == 2)
        #expect(log.snapshot().entries.count == 3)
        #expect(!FileManager.default.fileExists(atPath: log.url.appendingPathExtension("tmp").path))
    }

    @Test
    func `an archive over its size limit is refused`() {
        let ring = LogRing()
        ring.append("kept", category: .app, date: Self.base)
        #expect(throws: DiagnosticsError.sizeLimit) {
            _ = try DiagnosticsBundleBuilder(redactor: Redactor(), maximumBytes: 64).build(rings: [ring], createdAt: Self.base)
        }
    }

    // MARK: Status vocabulary

    @Test
    func `status sentences never carry identifiers or dates`() {
        let id = UUID()
        let errors: [TunnelError] = [
            .anotherTunnelActive, .profileNotFound(id), .invalidConfiguration(.invalidProfile), .revisionConflict, .busy,
            .secretsUnavailable, .backendUnavailable, .serviceRecovering, .permissionDenied, .timedOut, .engine(code: -7), .cancelled,
        ]
        for error in errors {
            let status = TunnelStatus(
                phase: .failed(error, blockedByPolicy: false, needsSecrets: true), protection: .captiveWindow(expires: Self.base),
                transport: nil, health: .idle, recentEvents: [],
            )
            let sentence = TunnelStatusSummary.sentence(for: status)
            #expect(sentence.hasPrefix("Tunnel status changed: failed, reason "))
            #expect(!sentence.contains(id.uuidString) && !sentence.contains("2023") && !sentence.contains("1700"))
        }
        #expect(TunnelStatusSummary.reason(.engine(code: -7)) == "engine error -7")
    }

    static func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appending(path: "scenario-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }
}
