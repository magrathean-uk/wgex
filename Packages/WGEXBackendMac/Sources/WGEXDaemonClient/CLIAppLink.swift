// SPDX-License-Identifier: MIT
import Foundation
#if os(macOS)
    import AppKit
#endif

/// The command line's way to the running app. Everything that needs the user's Keychain or the app's profile repository goes
/// through it: the tool holds neither. Tests inject doubles; production uses `system(bundleID:)`.
public struct CLIAppLink: Sendable {
    public let isRunning: @Sendable () -> Bool
    /// Opens `file` in the running app, which shows its own review. Returns whether the system accepted the request.
    public let openForImport: @Sendable (URL) async -> Bool
    public let send: @Sendable (CLIAppRequest) async throws -> CLIAppResponse

    public init(
        isRunning: @escaping @Sendable () -> Bool,
        openForImport: @escaping @Sendable (URL) async -> Bool,
        send: @escaping @Sendable (CLIAppRequest) async throws -> CLIAppResponse,
    ) {
        self.isRunning = isRunning; self.openForImport = openForImport; self.send = send
    }

    /// The app for the real tool; off the Mac there is none to reach.
    public static func standard(bundleID: String) -> CLIAppLink {
        #if os(macOS)
            system(bundleID: bundleID)
        #else
            CLIAppLink(isRunning: { false }, openForImport: { _ in false }, send: { _ in throw CLIAppSpoolError.timedOut })
        #endif
    }

    #if os(macOS)
        /// The running app, found by its bundle identifier. A file is opened with that running instance's own bundle (not
        /// "any copy with this identifier"), through `/usr/bin/open -a` with fixed arguments and no shell; the file is an
        /// absolute path, so it can never be read as an option.
        public static func system(bundleID: String, spool: CLIAppSpool = .standard) -> CLIAppLink {
            @Sendable func running() -> NSRunningApplication? {
                NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).first { !$0.isTerminated }
            }
            return CLIAppLink(
                isRunning: { running() != nil },
                openForImport: { file in
                    guard file.path.hasPrefix("/"), let bundle = running()?.bundleURL, bundle.path.hasPrefix("/") else { return false }
                    let process = Process()
                    process.executableURL = URL(fileURLWithPath: "/usr/bin/open")
                    process.arguments = ["-a", bundle.path, file.path]
                    process.standardOutput = FileHandle.nullDevice
                    process.standardError = FileHandle.nullDevice
                    do { try process.run() } catch { return false }
                    process.waitUntilExit()
                    return process.terminationStatus == 0
                },
                send: { try await spool.submit($0) },
            )
        }
    #endif
}
