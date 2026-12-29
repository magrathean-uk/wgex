// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Darwin
import Foundation

/// A request the command line hands to the running app. It holds public facts only: what to do, a tunnel identifier and a
/// switch value. No key, no path and no free text travels in it, and nothing in it says when it was made: the app orders and
/// ages requests by the file system's own times, which a program cannot set back.
public struct CLIAppRequest: Codable, Sendable, Equatable {
    public static let currentVersion = 2

    public enum Action: String, Codable, Sendable {
        /// Open the app's own export sheet for one tunnel. The person finishes there; nothing is written for the request.
        case openExport
        /// Open the app's own Export All flow.
        case openExportAll
        case setKillSwitch
    }

    public var version = Self.currentVersion
    public var id: UUID
    public var action: Action
    public var profileID: UUID?
    public var enabled: Bool?

    public init(id: UUID = UUID(), action: Action, profileID: UUID? = nil, enabled: Bool? = nil) {
        self.id = id; self.action = action; self.profileID = profileID; self.enabled = enabled
    }
}

/// A request as the app finds it: what it asks, and since when the command line has been waiting, by the file system's time.
public struct CLIPendingRequest: Sendable, Equatable {
    public let request: CLIAppRequest
    public let submitted: Date
}

/// The app's answer: one fixed word. The command line decides what to print from it and never prints text taken from the file.
public struct CLIAppResponse: Codable, Sendable, Equatable {
    public enum Status: String, Codable, Sendable {
        /// The change was made.
        case done
        /// The app's own export sheet is open; nothing has been written.
        case opened
        /// The person at the app said no.
        case declined
        /// A request of this kind was refused a moment ago, so this one was not even shown.
        case declinedRecently
        /// Nothing was changed: the app could not do it.
        case failed
        case notFound
        /// The app is showing something, mid-edit or mid-save; try again.
        case busy
    }

    public var version = CLIAppRequest.currentVersion
    public var id: UUID
    public var status: Status

    public init(id: UUID, status: Status) {
        self.id = id; self.status = status
    }
}

public enum CLIAppSpoolError: Error, Equatable, Sendable {
    /// The directory is not the user's own private one.
    case unsafeDirectory
    /// A file could not be written into the directory.
    case writeFailed
    case timedOut
    case unreadableAnswer
}

/// A private directory shared by the command line and the app. Requests and answers are small JSON files named by request id.
/// Only the owner may touch the directory (mode 0700, checked on every use), and every file is checked as a regular file the
/// owner wrote, of bounded size, before it is read. Any program of the same user can still write here, so nothing a request
/// says is trusted: it names an action and a tunnel identifier, the app asks the person before anything that lowers
/// protection, and an export only ever opens the app's own sheet.
public struct CLIAppSpool: Sendable {
    /// How long the command line waits for the app, and how long a request stays valid.
    public static let defaultWait: TimeInterval = 120
    internal static let maximumFileBytes = 4096
    /// Requests the app looks at in one scan; the rest are answered busy.
    public static let maximumPending = 4
    /// Requests read in one scan, oldest first; a flood beyond this is deleted unread.
    internal static let maximumScanned = 32

    public let directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    public static var standard: CLIAppSpool {
        CLIAppSpool(directory: CLITunnelCatalog.standardContainer.appendingPathComponent("cli-requests", isDirectory: true))
    }

    // MARK: Command line side

    /// Hands `request` to the app and waits for its answer. The request is withdrawn on every way out, so the app cannot act
    /// on it after the command line has stopped waiting, and no answer is left behind.
    public func submit(
        _ request: CLIAppRequest, wait: TimeInterval = CLIAppSpool.defaultWait, poll: Duration = .milliseconds(100),
    ) async throws -> CLIAppResponse {
        try prepareDirectory()
        try write(request, to: file(request.id, "request"))
        defer {
            unlink(file(request.id, "request").path)
            unlink(file(request.id, "response").path)
        }
        let deadline = ContinuousClock.now + .seconds(wait)
        while ContinuousClock.now < deadline {
            if let answer = try takeAnswer(request.id) { return answer }
            try await Task.sleep(for: poll)
        }
        if let answer = try takeAnswer(request.id) { return answer }
        throw CLIAppSpoolError.timedOut
    }

    private func takeAnswer(_ id: UUID) throws -> CLIAppResponse? {
        let url = file(id, "response")
        guard let data = Self.readSmallFile(url) else {
            if FileManager.default.fileExists(atPath: url.path) { throw CLIAppSpoolError.unreadableAnswer }
            return nil
        }
        unlink(url.path)
        guard let answer = try? JSONDecoder().decode(CLIAppResponse.self, from: data), answer.id == id,
              answer.version == CLIAppRequest.currentVersion else { throw CLIAppSpoolError.unreadableAnswer }
        return answer
    }

    // MARK: App side

    /// Requests waiting for the app, oldest first by the file system's change time (a program can set a file's modification
    /// time back but not its change time). Deleted without being read: anything older than the request lifetime, and anything
    /// beyond a scan's bound. Deleted as unreadable: files that are not a valid request. Requests beyond the pending bound are
    /// answered busy. Old answers and temporary files are reclaimed here too.
    public func pendingRequests(now: Date = Date()) -> [CLIPendingRequest] {
        guard (try? prepareDirectory()) != nil,
              let names = try? FileManager.default.contentsOfDirectory(atPath: directory.path).sorted() else { return [] }
        let oldest = now.addingTimeInterval(-Self.defaultWait)
        var requests: [(name: String, changed: Date)] = []
        for name in names {
            let url = directory.appendingPathComponent(name)
            let changed = Self.changeTime(url)
            if name.hasSuffix(".request") {
                // Too old to matter: gone without being read.
                guard let changed, changed >= oldest else { unlink(url.path); continue }
                requests.append((name, changed))
            } else if name.hasSuffix(".response") || name.hasSuffix(".tmp"), let changed, changed < oldest {
                unlink(url.path)
            }
        }
        requests.sort { ($0.changed, $0.name) < ($1.changed, $1.name) }
        var waiting: [CLIPendingRequest] = []
        for (index, entry) in requests.enumerated() {
            let url = directory.appendingPathComponent(entry.name)
            // Only the oldest few are even read; a flood behind them is deleted unread.
            guard index < Self.maximumScanned,
                  let data = Self.readSmallFile(url), let request = try? JSONDecoder().decode(CLIAppRequest.self, from: data),
                  request.version == CLIAppRequest.currentVersion, entry.name == request.id.uuidString + ".request",
                  Self.isShapeValid(request)
            else { unlink(url.path); continue }
            // The clock may have been set back since: nobody has been waiting for less than no time.
            waiting.append(CLIPendingRequest(request: request, submitted: min(entry.changed, now)))
        }
        for extra in waiting.dropFirst(Self.maximumPending).map(\.request) where claim(extra) {
            respond(CLIAppResponse(id: extra.id, status: .busy))
        }
        return Array(waiting.prefix(Self.maximumPending))
    }

    /// Claims the request, so nobody acts on it twice. False when the command line withdrew it first.
    public func claim(_ request: CLIAppRequest) -> Bool {
        unlink(file(request.id, "request").path) == 0
    }

    public func respond(_ response: CLIAppResponse) {
        try? write(response, to: file(response.id, "response"))
    }

    /// Whether the fields an action needs are all there. The app still re-checks everything it uses.
    internal static func isShapeValid(_ request: CLIAppRequest) -> Bool {
        switch request.action {
        case .openExport: request.profileID != nil
        case .openExportAll: true
        case .setKillSwitch: request.profileID != nil && request.enabled != nil
        }
    }

    private static func changeTime(_ url: URL) -> Date? {
        var info = stat()
        guard lstat(url.path, &info) == 0 else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(info.st_ctimespec.tv_sec) + TimeInterval(info.st_ctimespec.tv_nsec) / 1e9)
    }

    // MARK: Files

    private func file(_ id: UUID, _ kind: String) -> URL {
        directory.appendingPathComponent(id.uuidString + "." + kind)
    }

    /// Creates the directory 0700 when absent, and refuses one that is a link, not the user's, or open to others.
    @discardableResult
    public func prepareDirectory() throws -> URL {
        var info = stat()
        if lstat(directory.path, &info) != 0 {
            try FileManager.default.createDirectory(
                at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700],
            )
            guard lstat(directory.path, &info) == 0 else { throw CLIAppSpoolError.unsafeDirectory }
        }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == getuid(), info.st_mode & 0o077 == 0 else {
            throw CLIAppSpoolError.unsafeDirectory
        }
        return directory
    }

    /// Writes beside the destination with 0600 from creation, then renames, so a reader never sees half a file.
    private func write(_ value: some Encodable, to url: URL) throws {
        let data = try JSONEncoder.spool.encode(value)
        let temporary = directory.appendingPathComponent("\(UUID().uuidString).tmp")
        let descriptor = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw CLIAppSpoolError.writeFailed }
        defer { close(descriptor) }
        let written = data.withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress, $0.count) }
        guard written == data.count, rename(temporary.path, url.path) == 0 else {
            unlink(temporary.path)
            throw CLIAppSpoolError.writeFailed
        }
    }

    /// A regular file of the owner, at most `maximumFileBytes`; nil for anything else.
    internal static func readSmallFile(_ url: URL) -> Data? {
        let descriptor = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return nil }
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == getuid(),
              info.st_size <= maximumFileBytes else { close(descriptor); return nil }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        return try? handle.read(upToCount: maximumFileBytes)
    }
}

private extension JSONEncoder {
    static var spool: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }
}
