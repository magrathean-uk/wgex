// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS)
    import Darwin
    import Foundation

    /// What Sparkle leaves on this Mac between "downloaded" and "installed": the download and extracted update in
    /// `~/Library/Caches/<bundle id>/org.sparkle-project.Sparkle`, and its processes, which wait for WGEX to quit and then
    /// replace the app. An uninstall removes both so that the quit that ends it cannot install anything. The installer and its
    /// progress app run from inside the app's own Sparkle framework, not from the cache. With a root-owned app the installer runs
    /// as root and cannot be stopped here, but it gives up when the progress app, which always runs as the user, ends before WGEX.
    internal enum MacSparkleRemnants {
        /// Stops the waiting Sparkle processes of this app (SIGTERM; same user only) and removes the update cache.
        /// Best effort: whatever cannot be stopped or removed is left, and the uninstall goes on.
        internal static func discard(
            bundleIdentifier: String?,
            caches: URL? = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first,
            frameworks: URL? = Bundle.main.privateFrameworksURL,
        ) {
            guard let bundleIdentifier, !bundleIdentifier.isEmpty, !bundleIdentifier.contains("/"), let caches else { return }
            let directory = caches.appendingPathComponent(bundleIdentifier, isDirectory: true)
                .appendingPathComponent("org.sparkle-project.Sparkle", isDirectory: true)
            let framework = frameworks?.appendingPathComponent("Sparkle.framework", isDirectory: true)
            for pid in waitingInstallers(under: [directory, framework].compactMap { $0?.path }) {
                kill(pid, SIGTERM)
            }
            try? FileManager.default.removeItem(at: directory)
        }

        /// Processes of this user that run an executable from inside one of the folders.
        private static func waitingInstallers(under directories: [String]) -> [pid_t] {
            let prefixes = directories.map { $0.hasSuffix("/") ? $0 : $0 + "/" }
            let capacity = proc_listallpids(nil, 0)
            guard capacity > 0 else { return [] }
            var pids = [pid_t](repeating: 0, count: Int(capacity) * 2)
            let count = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
            guard count > 0 else { return [] }
            var matches: [pid_t] = []
            var path = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
            for pid in pids.prefix(count) where pid > 1 && pid != getpid() {
                let length = Int(proc_pidpath(pid, &path, UInt32(path.count)))
                guard length > 0 else { continue }
                let executable = String(decoding: path.prefix(length).map { UInt8(bitPattern: $0) }, as: UTF8.self)
                if prefixes.contains(where: { executable.hasPrefix($0) }) { matches.append(pid) }
            }
            return matches
        }
    }
#endif
