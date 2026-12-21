// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore
    import WGEXUI

    /// Runs `/usr/sbin/scutil` from the unprivileged app for the migration check (docs/design/migration.md section 2.2).
    /// Only two argument shapes are allowed, `--nc list` and `--nc show <service UUID>`; there is no shell, the environment is
    /// cleared apart from `LC_ALL=C`, standard input is empty, and a call is cut off after `timeout` or when its output passes
    /// `ScutilNCParser.maximumInputBytes`. It reads the system's VPN list and nothing else: it never starts, stops or edits a VPN.
    public nonisolated struct MacScutilRunner: ScutilRunning {
        public enum Failure: Error, Equatable {
            case notAllowed, launchFailed, timedOut, outputTooLarge, readFailed, exited(Int32)
        }

        public static let scutilPath = "/usr/sbin/scutil"

        public let executable: URL
        public let timeout: TimeInterval
        public let maximumBytes: Int
        /// How long a child gets to leave after SIGTERM before it is killed (SIGKILL cannot be ignored).
        public let killGrace: TimeInterval

        public init(
            executable: URL = URL(filePath: scutilPath), timeout: TimeInterval = 5, maximumBytes: Int = ScutilNCParser.maximumInputBytes,
            killGrace: TimeInterval = 1,
        ) {
            self.executable = executable; self.timeout = timeout; self.maximumBytes = maximumBytes; self.killGrace = killGrace
        }

        /// `--nc list`, or `--nc show` followed by one service UUID.
        public static func isAllowed(_ arguments: [String]) -> Bool {
            switch arguments.count {
            case 2: arguments == ["--nc", "list"]
            case 3: arguments[0] == "--nc" && arguments[1] == "show" && UUID(uuidString: arguments[2]) != nil
            default: false
            }
        }

        public func run(arguments: [String]) async throws -> String {
            guard Self.isAllowed(arguments) else { throw Failure.notAllowed }
            return try await withCheckedThrowingContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    continuation.resume(with: Result { try execute(arguments) })
                }
            }
        }

        /// Blocking; called off the main thread. `arguments` are not checked here (tests run harmless programs through it).
        public func execute(_ arguments: [String]) throws -> String {
            let process = Process()
            process.executableURL = executable
            process.arguments = arguments
            process.environment = ["LC_ALL": "C"]
            process.standardInput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            let pipe = Pipe()
            process.standardOutput = pipe
            do { try process.run() } catch { throw Failure.launchFailed }
            let state = Outcome()
            let timer = DispatchSource.makeTimerSource(queue: .global())
            timer.schedule(deadline: .now() + timeout)
            let grace = killGrace
            timer.setEventHandler {
                state.set(.timedOut)
                Self.stop(process, grace: grace)
            }
            timer.resume()
            defer { timer.cancel() }
            var output = Data()
            let reader = pipe.fileHandleForReading
            while true {
                // The non-throwing read raises an Objective-C exception on a read error; the throwing read does not.
                let chunk: Data?
                do { chunk = try reader.read(upToCount: 64 * 1024) } catch {
                    state.set(.readFailed)
                    Self.stop(process, grace: grace)
                    break
                }
                guard let chunk, !chunk.isEmpty else { break }
                output.append(chunk)
                if output.count > maximumBytes {
                    state.set(.outputTooLarge)
                    Self.stop(process, grace: grace)
                    break
                }
            }
            process.waitUntilExit()
            if let failure = state.value { throw failure }
            guard process.terminationStatus == 0 else { throw Failure.exited(process.terminationStatus) }
            return String(decoding: output, as: UTF8.self)
        }

        /// SIGTERM now, SIGKILL after the grace period if the child is still there: a child that ignores SIGTERM cannot hold
        /// the reader, `waitUntilExit` and the "Checking…" state forever.
        private static func stop(_ process: Process, grace: TimeInterval) {
            process.terminate()
            let pid = process.processIdentifier
            DispatchQueue.global().asyncAfter(deadline: .now() + grace) {
                if process.isRunning { kill(pid, SIGKILL) }
            }
        }

        /// The first cause wins; written by the timer and the reader.
        private final class Outcome: @unchecked Sendable {
            private let lock = NSLock()
            private var failure: Failure?
            var value: Failure? { lock.withLock { failure } }
            func set(_ new: Failure) { lock.withLock { failure = failure ?? new } }
        }
    }
#endif
