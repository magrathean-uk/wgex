// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import Synchronization

/// What one hook command did.
public struct HookShellResult: Sendable, Equatable {
    /// The shell's exit status; nil when it was killed by a signal or never started.
    public var exitStatus: Int32?
    public var timedOut: Bool
    public var launchFailed: Bool
    /// Combined stdout and stderr, truncated to ``SystemHookShell/maximumOutput`` bytes.
    public var output: String

    public init(exitStatus: Int32?, timedOut: Bool = false, launchFailed: Bool = false, output: String = "") {
        self.exitStatus = exitStatus; self.timedOut = timedOut; self.launchFailed = launchFailed; self.output = output
    }

    public var succeeded: Bool {
        exitStatus == 0 && !timedOut && !launchFailed
    }
}

public protocol HookShelling: Sendable {
    func run(_ command: String, timeout: Duration) async -> HookShellResult
}

/// Runs one command with `/bin/sh -c` in a new process group, with an explicit minimal environment, stdin from /dev/null,
/// working directory `/` and no inherited descriptors. After `timeout` (or when the task is cancelled) the whole process
/// group is killed with SIGKILL.
///
/// Limit: the group kill reaches only processes still in the hook's process group. A hook that calls `setsid`, double-forks
/// into another session or otherwise changes its group escapes the kill and keeps running as root after the timeout; the
/// time limit bounds the shell WGEX waits for, not everything the hook starts. Consent to a hook is consent to that.
public struct SystemHookShell: HookShelling {
    public static let environment = ["PATH=/usr/bin:/bin:/usr/sbin:/sbin"]
    public static let maximumOutput = 64 * 1024

    public init() {}

    public func run(_ command: String, timeout: Duration) async -> HookShellResult {
        let cancelled = Mutex(false)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    continuation.resume(returning: Self.execute(command, timeout: timeout, cancelled: cancelled))
                }
            }
        } onCancel: {
            cancelled.withLock { $0 = true }
        }
    }

    /// Own process group, default signal dispositions, empty signal mask, and no inherited descriptors.
    private static func isolate(_ attributes: inout posix_spawnattr_t?) {
        var allSignals = sigset_t(), noSignals = sigset_t()
        sigfillset(&allSignals); sigemptyset(&noSignals)
        posix_spawnattr_setsigdefault(&attributes, &allSignals)
        posix_spawnattr_setsigmask(&attributes, &noSignals)
        posix_spawnattr_setpgroup(&attributes, 0)
        posix_spawnattr_setflags(
            &attributes, Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_CLOEXEC_DEFAULT),
        )
    }

    private static func execute(_ command: String, timeout: Duration, cancelled: borrowing Mutex<Bool>) -> HookShellResult {
        var pipeEnds: [Int32] = [-1, -1]
        guard pipe(&pipeEnds) == 0 else { return HookShellResult(exitStatus: nil, launchFailed: true) }
        let (readEnd, writeEnd) = (pipeEnds[0], pipeEnds[1])
        _ = fcntl(readEnd, F_SETFD, FD_CLOEXEC); _ = fcntl(readEnd, F_SETFL, O_NONBLOCK)
        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        posix_spawn_file_actions_init(&actions); posix_spawnattr_init(&attributes)
        defer { posix_spawn_file_actions_destroy(&actions); posix_spawnattr_destroy(&attributes) }
        posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_adddup2(&actions, writeEnd, 1)
        posix_spawn_file_actions_adddup2(&actions, writeEnd, 2)
        posix_spawn_file_actions_addchdir(&actions, "/")
        isolate(&attributes)
        let argv: [UnsafeMutablePointer<CChar>?] = ["/bin/sh", "-c", command].map { strdup($0) } + [nil]
        let envp: [UnsafeMutablePointer<CChar>?] = environment.map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) }; envp.forEach { free($0) } }
        var pid: pid_t = 0
        // A start cancelled before the process exists must not create one; later cancellation is handled by the kill below.
        if cancelled.withLock({ $0 }) { close(writeEnd); close(readEnd); return HookShellResult(exitStatus: nil) }
        let started = posix_spawn(&pid, "/bin/sh", &actions, &attributes, argv, envp)
        close(writeEnd)
        guard started == 0 else { close(readEnd); return HookShellResult(exitStatus: nil, launchFailed: true) }

        // Elapsed time, as the hook budget: a correction of the wall clock must neither cut a hook short nor extend it.
        let deadline = ContinuousClock.now + timeout
        var output = Data(); var buffer = [UInt8](repeating: 0, count: 4096)
        var status: Int32 = 0; var exited = false; var timedOut = false
        func drain() {
            while true {
                let count = read(readEnd, &buffer, buffer.count)
                if count <= 0 { return }
                if output.count < maximumOutput { output.append(contentsOf: buffer.prefix(min(count, maximumOutput - output.count))) }
            }
        }
        while !exited {
            drain()
            if waitpid(pid, &status, WNOHANG) == pid { exited = true; break }
            if cancelled.withLock({ $0 }) || ContinuousClock.now >= deadline {
                timedOut = !cancelled.withLock { $0 }
                kill(-pid, SIGKILL)
                waitpid(pid, &status, 0); exited = true
                break
            }
            var descriptor = pollfd(fd: readEnd, events: Int16(POLLIN), revents: 0)
            _ = poll(&descriptor, 1, 20)
        }
        drain(); close(readEnd)
        let text = String(decoding: output, as: UTF8.self)
        if timedOut || cancelled.withLock({ $0 }) {
            return HookShellResult(exitStatus: nil, timedOut: timedOut, output: text)
        }
        let code: Int32? = (status & 0x7F) == 0 ? (status >> 8) & 0xFF : nil
        return HookShellResult(exitStatus: code, output: text)
    }
}
