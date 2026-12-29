// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Darwin
import Foundation
import WGEXCore
import WGEXProfileStore

/// What the command line can read of the app's saved tunnels: the public documents only. Keys are not here; they live in the
/// user's Keychain, which this tool has no entitlement to reach.
public struct CLITunnelReading: Sendable, Equatable {
    public var tunnels: [TunnelProfile]
    /// Documents that exist but cannot be read from here (damaged, or written by another version). The app repairs or
    /// migrates them when it opens.
    public var unreadable: Int

    public init(tunnels: [TunnelProfile], unreadable: Int = 0) {
        self.tunnels = tunnels; self.unreadable = unreadable
    }
}

/// Read-only access to the app's profile store. It never writes, migrates, reclaims or locks anything: `ProfileStore.list`
/// would do all three, and a second writer beside the app is exactly what this tool must not be.
public struct CLITunnelCatalog: Sendable {
    public let read: @Sendable () throws -> CLITunnelReading

    public init(read: @escaping @Sendable () throws -> CLITunnelReading) {
        self.read = read
    }

    /// The app's own container (`~/Library/Application Support/WGEX`).
    public static var standardContainer: URL {
        URL.applicationSupportDirectory.appendingPathComponent("WGEX", isDirectory: true)
    }

    public static let appStore = CLITunnelCatalog.directory(standardContainer)

    public static func directory(_ container: URL) -> CLITunnelCatalog {
        CLITunnelCatalog { try readProfiles(in: container) }
    }

    private static func readProfiles(in container: URL) throws -> CLITunnelReading {
        let directory = container.appendingPathComponent("profiles", isDirectory: true)
        guard let names = try ProfileStore.ifPresent({
            try FileManager.default.contentsOfDirectory(atPath: directory.path)
        }) else { return CLITunnelReading(tunnels: []) }
        let files = names.map { directory.appendingPathComponent($0) }
            .filter { $0.pathExtension == "json" && UUID(uuidString: $0.deletingPathExtension().lastPathComponent) != nil }
        var reading = CLITunnelReading(tunnels: [])
        for file in files {
            if let profile = document(at: file) { reading.tunnels.append(profile) } else { reading.unreadable += 1 }
        }
        reading.tunnels.sort {
            let order = $0.name.localizedStandardCompare($1.name)
            return order == .orderedSame ? $0.id.uuidString < $1.id.uuidString : order == .orderedAscending
        }
        return reading
    }

    /// A document this tool can trust as the app would: only versions with the current fields, the id matching the file name, the app's
    /// own storage checks passing. Anything else is left for the app, which can migrate or quarantine it.
    private static func document(at url: URL) -> TunnelProfile? {
        guard let id = UUID(uuidString: url.deletingPathExtension().lastPathComponent),
              let data = boundedRegularFile(url, limit: ProfileStore.maximumProfileBytes),
              let document = try? JSONDecoder().decode(ProfileDocument.self, from: data),
              (ProfileDocument.oldestVersionWithCurrentFields ... ProfileDocument.currentSchemaVersion).contains(document.schemaVersion),
              document.profile.schemaVersion == TunnelProfile.currentSchemaVersion,
              document.profile.id == id,
              !document.profile.storageDiagnostics().contains(where: { $0.severity == .error })
        else { return nil }
        return document.profile
    }

    /// The file's bytes when it is a regular file (not a link, FIFO or device) of at most `limit` bytes.
    internal static func boundedRegularFile(_ url: URL, limit: Int) -> Data? {
        let descriptor = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG, Int(info.st_size) <= limit,
              let data = try? handle.read(upToCount: limit + 1), data.count <= limit else { return nil }
        return data
    }
}

/// How a command's tunnel argument resolved.
internal enum CLITunnelResolution: Equatable {
    case found(UUID)
    case notFound(String)
    case ambiguous(String, [CLITunnelCandidate])
    /// Some saved documents cannot be read here, so a name could be shared with a tunnel that is not visible: the UUID is
    /// needed.
    case nameUnreliable(String, unreadable: Int)
}

internal struct CLITunnelCandidate: Equatable {
    internal let id: UUID
    internal let name: String
}

internal extension CLITunnelResolution {
    /// A UUID is taken as it is, as every command always did: the daemon may know a tunnel the store does not show. Unless a
    /// saved tunnel is named with that very text, which is ambiguous and refused. Anything else is an exact, case-sensitive
    /// name; two tunnels with the same name are refused, never guessed between, and no name is trusted while some saved
    /// document cannot be read here.
    static func resolve(_ argument: String, catalog: CLITunnelCatalog) throws -> CLITunnelResolution {
        if let id = UUID(uuidString: argument) {
            // An unreadable store leaves the UUID as given, as before.
            guard let reading = try? catalog.read() else { return .found(id) }
            let named = reading.tunnels.filter { $0.name == argument && $0.id != id }
            guard !named.isEmpty else { return .found(id) }
            let own = reading.tunnels.first { $0.id == id }?.name ?? "the tunnel with this UUID"
            return .ambiguous(
                argument,
                [CLITunnelCandidate(id: id, name: own)] + named.map { CLITunnelCandidate(id: $0.id, name: $0.name) },
            )
        }
        let reading = try catalog.read()
        guard reading.unreadable == 0 else { return .nameUnreliable(argument, unreadable: reading.unreadable) }
        let matches = reading.tunnels.filter { $0.name == argument }
        switch matches.count {
        case 0: return .notFound(argument)
        case 1: return .found(matches[0].id)
        default: return .ambiguous(argument, matches.map { CLITunnelCandidate(id: $0.id, name: $0.name) })
        }
    }
}
