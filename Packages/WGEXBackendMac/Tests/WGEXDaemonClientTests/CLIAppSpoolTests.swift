// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import Testing
import WGEXDaemonClient

/// The directory the command line and the app share. It carries public facts only, and the app acts on what it finds there only
/// when the owner wrote it, it is fresh, and the command line is still waiting.
@Suite(.timeLimit(.minutes(1)))
private struct CLIAppSpoolTests {
    private func spool() throws -> (CLIAppSpool, URL) {
        let root = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("wgex-spool-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return (CLIAppSpool(directory: root.appendingPathComponent("cli-requests", isDirectory: true)), root)
    }

    private func mode(_ url: URL) throws -> Int {
        try #require(FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int)
    }

    @Test
    func `a request reaches the app once, and its answer reaches the command line`() async throws {
        let (spool, root) = try spool()
        defer { try? FileManager.default.removeItem(at: root) }
        let request = CLIAppRequest(action: .setKillSwitch, profileID: UUID(), enabled: true)
        let (answer, answered) = try await responding(with: {
            guard let pending = spool.pendingRequests().first?.request else { return nil as CLIAppRequest? }
            #expect(spool.claim(pending))
            #expect(!spool.claim(pending), "a claimed request cannot be acted on twice")
            spool.respond(CLIAppResponse(id: pending.id, status: .done))
            return pending
        }, while: { try await spool.submit(request, wait: 10, poll: .milliseconds(10)) })
        let seen = try #require(answered)
        #expect(answer.status == .done)
        #expect(seen.id == request.id && seen.action == request.action && seen.profileID == request.profileID && seen.enabled == true)
        // Both files are gone afterwards, and the directory is the user's alone.
        #expect(try FileManager.default.contentsOfDirectory(atPath: spool.directory.path).isEmpty)
        #expect(try mode(spool.directory) == 0o700)
    }

    private func plant(_ request: CLIAppRequest, in spool: CLIAppSpool, as name: String? = nil, extra: Int = 0) throws -> URL {
        try FileManager.default.createDirectory(
            at: spool.directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700],
        )
        var data = try JSONEncoder().encode(request)
        data.append(Data(repeating: 0x20, count: extra))
        let url = spool.directory.appendingPathComponent(name ?? "\(request.id.uuidString).request")
        try data.write(to: url)
        return url
    }

    @Test
    func `a request is withdrawn on every way out, so the app cannot act on it later`() async throws {
        let (spool, root) = try spool()
        defer { try? FileManager.default.removeItem(at: root) }
        await #expect(throws: CLIAppSpoolError.timedOut) {
            try await spool.submit(CLIAppRequest(action: .openExportAll), wait: 0.2, poll: .milliseconds(10))
        }
        #expect(spool.pendingRequests().isEmpty)

        // A garbled answer ends the command, and the request does not stay behind to be shown to the person later.
        let request = CLIAppRequest(action: .setKillSwitch, profileID: UUID(), enabled: false)
        let asked = spool.directory.appendingPathComponent("\(request.id.uuidString).request")
        let url = spool.directory.appendingPathComponent("\(request.id.uuidString).response")
        let (_, answeredWithGarbage) = try await responding(with: {
            guard FileManager.default.fileExists(atPath: asked.path) else { return nil as Bool? }
            try Data("not json".utf8).write(to: url)
            return true
        }, while: { () async -> Void in
            await #expect(throws: CLIAppSpoolError.unreadableAnswer) {
                try await spool.submit(request, wait: 5, poll: .milliseconds(10))
            }
        })
        #expect(answeredWithGarbage == true)
        #expect(try FileManager.default.contentsOfDirectory(atPath: spool.directory.path).isEmpty)
    }

    @Test
    func `a request carries no path and no free text`() throws {
        let data = try JSONEncoder().encode(CLIAppRequest(action: .setKillSwitch, profileID: UUID(), enabled: true))
        let keys = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any]).keys
        #expect(Set(keys) == ["version", "id", "action", "profileID", "enabled"])
    }

    @Test
    func `the app ignores what is stale, forged, malformed, oversized or linked`() throws {
        let (spool, root) = try spool()
        defer { try? FileManager.default.removeItem(at: root) }
        let good = CLIAppRequest(action: .openExportAll)
        let noTunnel = CLIAppRequest(action: .setKillSwitch, enabled: true)
        let noSwitch = CLIAppRequest(action: .setKillSwitch, profileID: UUID())
        let big = CLIAppRequest(action: .openExportAll)
        let linked = CLIAppRequest(action: .openExportAll)
        _ = try plant(good, in: spool)
        let bad = try [
            plant(noTunnel, in: spool), plant(noSwitch, in: spool), plant(good, in: spool, as: "\(UUID().uuidString).request"),
            plant(big, in: spool, extra: 5000),
        ]
        // A link to a file is never followed.
        let target = root.appendingPathComponent("elsewhere")
        try JSONEncoder().encode(linked).write(to: target)
        let link = spool.directory.appendingPathComponent("\(linked.id.uuidString).request")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)

        #expect(spool.pendingRequests().map(\.request.id) == [good.id])
        // Everything else was deleted rather than left to be read again; the link's target was never touched.
        for url in bad { #expect(!FileManager.default.fileExists(atPath: url.path)) }
        #expect(FileManager.default.fileExists(atPath: target.path))

        // After the request lifetime the good one is dropped too, unread.
        #expect(spool.pendingRequests(now: Date().addingTimeInterval(CLIAppSpool.defaultWait + 5)).isEmpty)
        #expect(!FileManager.default.fileExists(atPath: spool.directory.appendingPathComponent("\(good.id.uuidString).request").path))
    }

    @Test
    func `requests are ordered by when the file system saw them, whatever the file claims`() throws {
        let (spool, root) = try spool()
        defer { try? FileManager.default.removeItem(at: root) }
        let first = CLIAppRequest(action: .setKillSwitch, profileID: UUID(), enabled: false)
        let planted = CLIAppRequest(action: .setKillSwitch, profileID: UUID(), enabled: false)
        _ = try plant(first, in: spool)
        Thread.sleep(forTimeInterval: 0.02)
        let late = try plant(planted, in: spool)
        // A program can set a file's modification time back, to try to be served first. The change time is not settable.
        var times = [timeval(tv_sec: 1000, tv_usec: 0), timeval(tv_sec: 1000, tv_usec: 0)]
        #expect(utimes(late.path, &times) == 0)
        #expect(spool.pendingRequests().map(\.request.id) == [first.id, planted.id])
    }

    @Test
    func `a waiting request carries the time it was written, never one in the future`() throws {
        let (spool, root) = try spool()
        defer { try? FileManager.default.removeItem(at: root) }
        let before = Date()
        _ = try plant(CLIAppRequest(action: .openExportAll), in: spool)
        let after = Date()
        // Found a minute later: the minute has passed for the command line too. File times are a little coarser than the clock.
        let found = try #require(spool.pendingRequests(now: after.addingTimeInterval(60)).first)
        #expect(found.submitted >= before.addingTimeInterval(-0.1) && found.submitted <= after.addingTimeInterval(0.1))
        // With the clock set back meanwhile the file looks newer than now.
        let past = before.addingTimeInterval(-30)
        #expect(spool.pendingRequests(now: past).first?.submitted == past)
    }

    @Test
    func `a flood is cut to four, the rest answered busy or dropped, and old leftovers are reclaimed`() throws {
        let (spool, root) = try spool()
        defer { try? FileManager.default.removeItem(at: root) }
        let flood = (0 ..< 40).map { _ in CLIAppRequest(action: .openExportAll) }
        for request in flood {
            _ = try plant(request, in: spool)
            Thread.sleep(forTimeInterval: 0.002)
        }
        let old = spool.directory.appendingPathComponent("\(UUID().uuidString).response")
        let temporary = spool.directory.appendingPathComponent("\(UUID().uuidString).tmp")
        try Data("{}".utf8).write(to: old); try Data("{}".utf8).write(to: temporary)

        let served = spool.pendingRequests()
        #expect(served.map(\.request.id) == flood.prefix(4).map(\.id))
        let left = try FileManager.default.contentsOfDirectory(atPath: spool.directory.path)
        #expect(left.filter { $0.hasSuffix(".request") }.count == 4)
        // Requests within the scan bound got a truthful "busy"; the rest were deleted unread.
        let busy = left.filter { $0.hasSuffix(".response") && $0 != old.lastPathComponent }
        #expect(busy.count == 28)
        let answered = try busy.map { name in
            let data = try Data(contentsOf: spool.directory.appendingPathComponent(name))
            let reply = try JSONDecoder().decode(CLIAppResponse.self, from: data)
            #expect(reply == CLIAppResponse(id: reply.id, status: .busy))
            #expect(name == "\(reply.id.uuidString).response")
            return reply.id
        }
        #expect(Set(answered) == Set(flood[4 ..< 32].map(\.id)))
        #expect(FileManager.default.fileExists(atPath: old.path) && FileManager.default.fileExists(atPath: temporary.path))

        _ = spool.pendingRequests(now: Date().addingTimeInterval(CLIAppSpool.defaultWait + 5))
        #expect(try FileManager.default.contentsOfDirectory(atPath: spool.directory.path).isEmpty)
    }

    @Test
    func `a directory open to others or reached through a link is refused`() async throws {
        let (spool, root) = try spool()
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(
            at: spool.directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755],
        )
        await #expect(throws: CLIAppSpoolError.unsafeDirectory) {
            try await spool.submit(CLIAppRequest(action: .openExportAll), wait: 0.1, poll: .milliseconds(10))
        }
        // A valid, fresh request in the open folder is not read: another user could have written it.
        let planted = try plant(CLIAppRequest(action: .openExportAll), in: spool)
        #expect(spool.pendingRequests().isEmpty)
        #expect(FileManager.default.fileExists(atPath: planted.path), "nor is anything in that folder touched")
        // The same request counts once the folder is private, so it was the folder that was refused.
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: spool.directory.path)
        #expect(spool.pendingRequests().count == 1)
        let real = root.appendingPathComponent("real", isDirectory: true)
        try FileManager.default.createDirectory(at: real, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let linked = CLIAppSpool(directory: root.appendingPathComponent("linked", isDirectory: true))
        try FileManager.default.createSymbolicLink(at: linked.directory, withDestinationURL: real)
        await #expect(throws: CLIAppSpoolError.unsafeDirectory) {
            try await linked.submit(CLIAppRequest(action: .openExportAll), wait: 0.1, poll: .milliseconds(10))
        }
        _ = try plant(CLIAppRequest(action: .openExportAll), in: CLIAppSpool(directory: real))
        #expect(linked.pendingRequests().isEmpty)
        #expect(CLIAppSpool(directory: real).pendingRequests().count == 1)
    }
}
