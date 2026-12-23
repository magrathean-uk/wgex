// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS)
    import Darwin
    import Foundation

    /// What Sparkle leaves on this Mac between "downloaded" and "installed": the download and extracted update in
    /// `~/Library/Caches/<bundle id>/org.sparkle-project.Sparkle`, and its installer process, which waits for WGEX to quit and
    /// then replaces the app. An uninstall removes both so that the quit that ends it cannot install anything.
    internal enum MacSparkleRemnants {
        /// Stops a waiting Sparkle installer of this app (SIGTERM; same user only) and removes the update cache.
        /// Best effort: whatever cannot be stopped or removed is left, and the uninstall goes on. After secure install the
        /// installer runs as root, where this signal cannot reach it. It runs only between an administrator's approval in
        /// Sparkle's window and the restart that follows, never while an update merely waits.
        internal static func discard(
            bundleIdentifier: String?,
            caches: URL? = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first,
        ) {
            guard let bundleIdentifier, !bundleIdentifier.isEmpty, !bundleIdentifier.contains("/"), let caches else { return }
            let directory = caches.appendingPathComponent(bundleIdentifier, isDirectory: true)
                .appendingPathComponent("org.sparkle-project.Sparkle", isDirectory: true)
            for pid in waitingInstallers(under: directory.path) {
                kill(pid, SIGTERM)
            }
            try? FileManager.default.removeItem(at: directory)
        }

        /// Processes of this user that run an executable from inside the update cache (Sparkle starts its installer from there).
        private static func waitingInstallers(under directory: String) -> [pid_t] {
            let prefix = directory.hasSuffix("/") ? directory : directory + "/"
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
                if executable.hasPrefix(prefix) { matches.append(pid) }
            }
            return matches
        }
    }
#endif
