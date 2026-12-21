// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// Probes scripted per step; every call is recorded with its arguments.
package final class FakeSelfTestProbes: SelfTestProbing, @unchecked Sendable {
    package struct Calls: Sendable {
        package var resolves: [(host: String, server: String, index: UInt32, timeout: Duration)] = []
        package var heads: [(host: String, address: String, index: UInt32, timeout: Duration)] = []
        package var connects: [(address: String, port: UInt16, index: UInt32, timeout: Duration)] = []
        package var datagrams: [(address: String, index: UInt32)] = []
    }

    /// Each closure gets the 0-based call number.
    package var onResolve: @Sendable (Int) async -> SelfTestResolution = { _ in .addresses(["17.253.144.10"]) }
    package var onHead: @Sendable (Int) async -> SelfTestProbeOutcome = { _ in .success }
    package var onConnect: @Sendable (Int) async -> SelfTestProbeOutcome = { _ in .success }
    private let state = Mutex(Calls())
    package var calls: Calls {
        state.withLock { $0 }
    }

    package init() {}

    package func resolve(host: String, server: String, interfaceIndex: UInt32, timeout: Duration) async -> SelfTestResolution {
        let number = state.withLock { value -> Int in
            value.resolves.append((host, server, interfaceIndex, timeout)); return value.resolves.count - 1
        }
        return await onResolve(number)
    }

    package func head(host: String, address: String, interfaceIndex: UInt32, timeout: Duration) async -> SelfTestProbeOutcome {
        let number = state.withLock { value -> Int in
            value.heads.append((host, address, interfaceIndex, timeout)); return value.heads.count - 1
        }
        return await onHead(number)
    }

    package func tcpConnect(address: String, port: UInt16, interfaceIndex: UInt32, timeout: Duration) async -> SelfTestProbeOutcome {
        let number = state.withLock { value -> Int in
            value.connects.append((address, port, interfaceIndex, timeout)); return value.connects.count - 1
        }
        return await onConnect(number)
    }

    package func sendDatagram(to address: String, interfaceIndex: UInt32, timeout _: Duration) async {
        state.withLock { $0.datagrams.append((address, interfaceIndex)) }
    }
}

/// Tunnel readings by call number; the last reading repeats, and `.gone` ends the tunnel.
package final class FakeSelfTestTunnel: SelfTestTunnelReading {
    private let script: @Sendable (Int) -> SelfTestReading
    private let count = Mutex(0)
    /// `nil` from the script means the tunnel is gone.
    package init(_ script: @escaping @Sendable (Int) -> SelfTestSample?) {
        self.script = { script($0).map(SelfTestReading.reading) ?? .gone }
    }

    package init(readings script: @escaping @Sendable (Int) -> SelfTestReading) {
        self.script = script
    }

    package var reads: Int {
        count.withLock { $0 }
    }

    package func sample() async -> SelfTestReading {
        script(count.withLock { value in defer { value += 1 }; return value })
    }
}

/// Holds callers until released, ignoring cancellation: a probe that never honours its timeout or cancellation.
package final class Parked: Sendable {
    private let waiters = Mutex<[CheckedContinuation<Void, Never>]>([])
    package init() {}
    package func park() async {
        await withCheckedContinuation { continuation in waiters.withLock { $0.append(continuation) } }
    }

    package func release() {
        let held = waiters.withLock { value in defer { value = [] }; return value }
        held.forEach { $0.resume() }
    }
}

/// Wakes only the runner's retry sleeps (`retry`) and, when `hangs` is set, the probe time limits, so a test never advances
/// time for a probe that already answered.
package func driveSelfTestClock(
    _ clock: HostClock, advancing durations: Set<Duration> = [.seconds(5)], while run: @escaping @Sendable () async -> SelfTestResult,
) async -> SelfTestResult {
    let task = Task { await run() }
    let driver = Task {
        for await duration in clock.sleeps where durations.contains(duration) {
            clock.advance(duration)
        }
    }
    let result = await task.value
    driver.cancel()
    return result
}
