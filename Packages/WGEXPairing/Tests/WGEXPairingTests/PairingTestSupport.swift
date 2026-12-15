// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXPairing

private struct ClockState {
    var now: Duration = .zero
    var waiters: [UUID: CheckedContinuation<Void, any Error>] = [:]
    var cancelled: Set<UUID> = []
}

package final class TestPairingClock: PairingClock, Sendable {
    private let storage = Mutex(ClockState())
    package var now: Duration {
        storage.withLock { $0.now }
    }

    package func advance(by duration: Duration) {
        let pending = storage.withLock { state in
            state.now += duration
            let pending = Array(state.waiters.values)
            state.waiters.removeAll()
            return pending
        }
        for waiter in pending {
            waiter.resume()
        }
    }

    package func sleep(until deadline: Duration) async throws {
        while now < deadline {
            let id = UUID()
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                    // Decided under the lock, resumed outside it, as HostClock does (consistency). The deadlock this rule
                    // prevents is on the advance path, which resumes a task that is already awaiting: that resume needs the
                    // task's status-record lock, a cancel holds it while its handler wants this lock. Here the continuation is
                    // resumed before its task awaits it, which needs no such lock; the rule is kept, not required, on this
                    // path (M1-31 VERIFY INFO 3).
                    let outcome = storage.withLock { state -> Result<Void, CancellationError>? in
                        if state.cancelled.remove(id) != nil || Task.isCancelled {
                            return .failure(CancellationError())
                        } else if state.now >= deadline {
                            return .success(())
                        }
                        state.waiters[id] = continuation
                        return nil
                    }
                    switch outcome {
                    case .failure: continuation.resume(throwing: CancellationError())
                    case .success: continuation.resume()
                    case nil: break
                    }
                }
            } onCancel: {
                let pending = self.storage.withLock { state in
                    let pending = state.waiters.removeValue(forKey: id)
                    if pending == nil {
                        state.cancelled.insert(id)
                    }
                    return pending
                }
                pending?.resume(throwing: CancellationError())
            }
        }
    }
}

package actor TestAdvertisement: PairingAdvertising {
    package private(set) var starts = 0
    package private(set) var stops = 0
    package func start() {
        starts += 1
    }

    package func stop() {
        stops += 1
    }
}

package enum PairingFixtures {
    package static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("Tests/Fixtures")

    package static func profile(_ name: String = "ipv6-dual-stack.conf") throws -> ParsedConfiguration {
        var bytes = try Array(Data(contentsOf: root.appendingPathComponent("conf/\(name)")))
        return try parseWgQuick(&bytes)
    }
}

/// Real version 1 sessions (manual and QR, both directions) recorded from the v1 actors before their removal.
/// Each file is the exact byte stream one side wrote: 4-byte big-endian frame lengths followed by frame bodies.
package enum PairingV1Fixtures {
    package static let streams = ["manual-from-sender", "manual-from-tv", "qr-from-sender", "qr-from-tv"]

    package static func frames(_ stream: String) throws -> [Data] {
        let bytes = try Data(contentsOf: PairingFixtures.root.appendingPathComponent("pairing/v1/\(stream).bin"))
        var frames: [Data] = []; var cursor = bytes.startIndex
        while cursor < bytes.endIndex {
            let length = bytes[cursor ..< cursor + 4].reduce(0) { $0 << 8 | Int($1) }
            try frames.append(PairingFrame.decode(bytes[cursor ..< cursor + 4 + length]))
            cursor += 4 + length
        }
        return frames
    }

    /// Every recorded frame body from both sessions.
    package static func all() throws -> [Data] {
        try streams.flatMap(frames)
    }

    /// The scanned text of the recorded v1 QR invitation.
    package static func qr() throws -> String {
        try String(contentsOf: PairingFixtures.root.appendingPathComponent("pairing/v1/qr-invitation.txt"), encoding: .utf8)
    }
}

package func expectPairingError(_ expected: PairingError, _ operation: () async throws -> Void) async {
    do { try await operation(); Issue.record("Expected typed pairing error") }
    catch let error as PairingError { #expect(error == expected) }
    catch { Issue.record("Unexpected error type") }
}
