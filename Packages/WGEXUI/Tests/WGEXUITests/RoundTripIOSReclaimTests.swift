// SPDX-License-Identifier: MIT

#if os(macOS)
    import Darwin
    import Foundation
    import Testing

    /// #13: an iOS export folder that an ended app never discarded is reclaimed by the next export or launch, and only such a folder.
    @MainActor
    private struct RoundTripIOSReclaimTests {
        @Test
        func `stale export folders are removed, recent ones and other files are not`() throws {
            let temporary = try RoundTripKit.scratch()
            defer { try? FileManager.default.removeItem(at: temporary) }
            func folder(_ name: String, age: TimeInterval) throws -> URL {
                let url = temporary.appendingPathComponent(name, isDirectory: true)
                try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
                try Data("keys".utf8).write(to: url.appendingPathComponent("WireGuard.zip"))
                let stamp = timeval(tv_sec: Int(Date().timeIntervalSince1970 - age), tv_usec: 0)
                #expect(utimes(url.path, [stamp, stamp]) == 0)
                return url
            }
            let prefix = IOSTunnelArchive.exportFolderPrefix
            let stale = try folder("\(prefix)\(UUID().uuidString)", age: 7200)
            let recent = try folder("\(prefix)\(UUID().uuidString)", age: 10)
            let foreign = try folder("\(prefix)notes", age: 7200)
            let other = try folder("Other-\(UUID().uuidString)", age: 7200)
            IOSTunnelArchive.reclaimStaleExports(in: temporary)
            #expect(!FileManager.default.fileExists(atPath: stale.path))
            for kept in [recent, foreign, other] { #expect(FileManager.default.fileExists(atPath: kept.path)) }
            // At launch nothing can be shared yet, so an age protects no export folder, not even one dated in the future.
            let ahead = try folder("\(prefix)\(UUID().uuidString)", age: -3600)
            IOSTunnelArchive.reclaimStaleExports(in: temporary, olderThan: -.infinity)
            for gone in [recent, ahead] { #expect(!FileManager.default.fileExists(atPath: gone.path)) }
            for kept in [foreign, other] { #expect(FileManager.default.fileExists(atPath: kept.path)) }
        }
    }
#endif
