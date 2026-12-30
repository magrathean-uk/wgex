// SPDX-License-Identifier: MIT

import Foundation
import Synchronization
import Testing
import WGEXCore
import WGEXPolicy

private final class TestHealthClock: HealthClock {
    private let time = Mutex<Duration>(.zero)
    fileprivate var now: Duration {
        time.withLock { $0 }
    }

    fileprivate func advance(_ duration: Duration) {
        time.withLock { $0 += duration }
    }
}

private struct HealthEvaluatorTests {
    @Test
    func `thirty minutes idle without keepalive remains idle without a probe`() {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        clock.advance(.seconds(1800))
        // An evaluation changes the probe state, so both facts are read from the first one.
        let first = evaluator.evaluate()
        #expect(first.level == .idle)
        #expect(first.requests.isEmpty)
        let again = evaluator.evaluate()
        #expect(again.level == .idle)
        #expect(again.requests.isEmpty)
    }

    @Test
    func `twenty seconds after engine no response event is unresponsive after the probe`() {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        // EngineEvent.txWithoutRx already reports a completed 15-second window.
        let first = evaluator.consume(.txWithoutRx(since: .seconds(-15)))
        #expect(first.level == .degraded(reason: "txWithoutRx"))
        #expect(first.requests == [.forceHandshake])
        clock.advance(.seconds(20))
        let result = evaluator.evaluate()
        #expect(result.level == .unresponsive)
        #expect(result.requests.isEmpty)
    }

    @Test
    func `unresponsive requires the next complete window and probe grace`() {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        #expect(evaluator.consume(.txWithoutRx(since: .seconds(-15))).requests == [.forceHandshake])
        clock.advance(.seconds(10))
        #expect(evaluator.evaluate().level == .degraded(reason: "txWithoutRx"))
        clock.advance(.seconds(5))
        #expect(evaluator.evaluate().level == .unresponsive)
    }

    @Test
    func `a delayed evaluation emits a probe before unresponsive judgement`() {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock, path: .unsatisfied)
        #expect(evaluator.consume(.txWithoutRx(since: .seconds(-15))).level == .offline)
        clock.advance(.seconds(200))
        let first = evaluator.updatePath(.satisfied)
        #expect(first.level == .degraded(reason: "txWithoutRx"))
        #expect(first.requests == [.forceHandshake])
        clock.advance(.seconds(9))
        #expect(evaluator.evaluate().level == .degraded(reason: "txWithoutRx"))
        clock.advance(.seconds(1))
        #expect(evaluator.evaluate().level == .unresponsive)
    }

    @Test
    func `unsatisfied path remains offline through receive handshake and carrier changes`() {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        #expect(evaluator.updatePath(.unsatisfied).level == .offline)
        #expect(evaluator.consume(.rx).level == .offline)
        #expect(evaluator.consume(.handshakeCompleted(at: Date())).level == .offline)
        #expect(evaluator.updateCarrier(.disconnected).level == .offline)
        #expect(evaluator.updateCarrier(.connected).level == .offline)
        clock.advance(.seconds(1800))
        #expect(evaluator.evaluate().level == .offline)
        #expect(evaluator.updatePath(.satisfied).level == .idle)
    }

    @Test
    func `one good window recovers from unresponsive`() {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        _ = evaluator.consume(.txWithoutRx(since: .seconds(-15)))
        clock.advance(.seconds(20))
        #expect(evaluator.evaluate().level == .unresponsive)
        #expect(evaluator.consume(.rx).level == .degraded(reason: "recovering"))
        clock.advance(.seconds(14))
        #expect(evaluator.consume(.rx).level == .degraded(reason: "recovering"))
        clock.advance(.seconds(1))
        #expect(evaluator.evaluate().level == .healthy)
    }

    @Test
    func `handshake resets all windows and permits a new probe episode`() {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        _ = evaluator.consume(.txWithoutRx(since: .seconds(-15)))
        clock.advance(.seconds(30))
        #expect(evaluator.evaluate().level == .unresponsive)
        let date = Date(timeIntervalSince1970: 123)
        let recovered = evaluator.consume(.handshakeCompleted(at: date))
        #expect(recovered.level == .healthy); #expect(recovered.lastHandshake == date)
        #expect(evaluator.consume(.txWithoutRx(since: clock.now)).requests == [.forceHandshake])
        #expect(evaluator.consume(.txWithoutRx(since: clock.now)).requests.isEmpty)
    }

    @Test
    func `duplicate engine events neither reset nor accelerate windows`() {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        _ = evaluator.consume(.txWithoutRx(since: .seconds(-15)))
        for _ in 0 ..< 100 {
            #expect(evaluator.consume(.txWithoutRx(since: .seconds(-15))).requests.isEmpty)
        }
        #expect(evaluator.evaluate().level == .degraded(reason: "txWithoutRx"))
        clock.advance(.seconds(15))
        #expect(evaluator.consume(.txWithoutRx(since: .seconds(-15))).level == .unresponsive)
    }

    @Test
    func `carrier failures cannot report healthy until reconnected`() {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        #expect(evaluator.updateCarrier(.disconnected).level == .degraded(reason: "carrierUnavailable"))
        #expect(evaluator.consume(.handshakeCompleted(at: Date())).level == .degraded(reason: "carrierUnavailable"))
        #expect(evaluator.updateCarrier(.connected).level == .healthy)
    }

    @Test
    func `returning path requires a new probe before stale failure judgement`() {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        _ = evaluator.consume(.txWithoutRx(since: .seconds(-15)))
        _ = evaluator.updatePath(.unsatisfied); clock.advance(.seconds(100))
        let resumed = evaluator.updatePath(.satisfied)
        #expect(resumed.requests == [.forceHandshake])
        #expect(resumed.level == .degraded(reason: "txWithoutRx"))
        #expect(resumed.txWithoutRxSince == .seconds(-15))
        clock.advance(.seconds(10))
        #expect(evaluator.evaluate().level == .unresponsive)
    }

    @Test
    func `a silent peer is asked once however often another one answers and lowers no level meanwhile`() throws {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        let alive = try PublicKey(rawValue: Data(repeating: 1, count: PublicKey.byteCount))
        let silent = try PublicKey(rawValue: Data(repeating: 2, count: PublicKey.byteCount))
        _ = evaluator.consume(.handshakeCompleted(peer: alive, at: Date()))
        let first = evaluator.consume(.txWithoutRx(peer: silent, since: clock.now))
        #expect(first.requests == [.forceHandshakeWith(silent)])
        #expect(first.level == .healthy)
        for _ in 0 ..< 8 {
            clock.advance(.seconds(15))
            #expect(evaluator.consume(.handshakeCompleted(peer: alive, at: Date())).requests.isEmpty)
            #expect(evaluator.consume(.rx).requests.isEmpty)
            let repeated = evaluator.consume(.txWithoutRx(peer: silent, since: .zero))
            #expect(repeated.requests.isEmpty)
            #expect(repeated.level == .healthy)
        }
        // Its own handshake ends the episode, so the next failure asks again.
        #expect(evaluator.consume(.handshakeCompleted(peer: silent, at: Date())).txWithoutRxSince == nil)
        #expect(evaluator.consume(.txWithoutRx(peer: silent, since: clock.now)).requests == [.forceHandshakeWith(silent)])
    }

    @Test
    func `the reported start is that of the earliest open episode, whenever it was heard`() throws {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        let first = try PublicKey(rawValue: Data(repeating: 1, count: PublicKey.byteCount))
        let second = try PublicKey(rawValue: Data(repeating: 2, count: PublicKey.byteCount))
        clock.advance(.seconds(60))
        _ = evaluator.consume(.txWithoutRx(peer: first, since: .seconds(40)))
        #expect(evaluator.consume(.txWithoutRx(peer: second, since: .seconds(10))).txWithoutRxSince == .seconds(10))
        #expect(evaluator.consume(.handshakeCompleted(peer: second, at: Date())).txWithoutRxSince == .seconds(40))
        #expect(evaluator.consume(.handshakeCompleted(peer: first, at: Date())).txWithoutRxSince == nil)
    }

    @Test
    func `the tunnel is unresponsive only once the last answering peer is silent too`() throws {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        let first = try PublicKey(rawValue: Data(repeating: 1, count: PublicKey.byteCount))
        let second = try PublicKey(rawValue: Data(repeating: 2, count: PublicKey.byteCount))
        _ = evaluator.consume(.handshakeCompleted(peer: first, at: Date()))
        _ = evaluator.consume(.txWithoutRx(peer: second, since: clock.now))
        clock.advance(.seconds(30))
        #expect(evaluator.evaluate().level == .healthy)
        let lost = evaluator.consume(.txWithoutRx(peer: first, since: clock.now))
        #expect(lost.level == .degraded(reason: "txWithoutRx"))
        #expect(lost.requests == [.forceHandshakeWith(first)])
        clock.advance(.seconds(15))
        #expect(evaluator.evaluate().level == .unresponsive)
    }

    /// The session of an idle server ends after three minutes: its old handshake must not hide that the server in use is dead.
    @Test
    func `an expired handshake of an idle peer is asked again and vouches for nothing meanwhile`() throws {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        let idle = try PublicKey(rawValue: Data(repeating: 1, count: PublicKey.byteCount))
        let used = try PublicKey(rawValue: Data(repeating: 2, count: PublicKey.byteCount))
        _ = evaluator.consume(.handshakeCompleted(peer: idle, at: Date()))
        clock.advance(.seconds(170))
        #expect(evaluator.consume(.txWithoutRx(peer: used, since: clock.now)).level == .healthy)
        clock.advance(.seconds(15))
        // The same episode of the silent peer: only the idle one is asked.
        let expired = evaluator.consume(.txWithoutRx(peer: used, since: clock.now))
        #expect(expired.requests == [.forceHandshakeWith(idle)])
        #expect(expired.level != .healthy)
        #expect(evaluator.consume(.txWithoutRx(peer: used, since: clock.now)).requests.isEmpty)
        #expect(evaluator.consume(.handshakeCompleted(peer: idle, at: Date())).level == .healthy)
        clock.advance(.seconds(180))
        #expect(evaluator.consume(.txWithoutRx(peer: used, since: clock.now)).requests.isEmpty)
    }

    /// Between two reports of the silent server only the tick runs. It must not call the tunnel healthy on an answer that has
    /// expired, and it must leave the new handshake to the next report, whose requests are executed.
    @Test
    func `an answer that expires between two failure events lowers the level at once and is asked again once`() throws {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        let answered = try PublicKey(rawValue: Data(repeating: 1, count: PublicKey.byteCount))
        let silent = try PublicKey(rawValue: Data(repeating: 2, count: PublicKey.byteCount))
        _ = evaluator.consume(.handshakeCompleted(peer: answered, at: Date()))
        clock.advance(.seconds(155))
        #expect(evaluator.consume(.txWithoutRx(peer: silent, since: clock.now)).requests == [.forceHandshakeWith(silent)])
        clock.advance(.seconds(15))
        #expect(evaluator.consume(.txWithoutRx(peer: silent, since: clock.now)).requests.isEmpty)
        clock.advance(.seconds(10))
        #expect(evaluator.evaluate().level == .healthy) // 180 s: the session still stands.
        clock.advance(.seconds(1))
        #expect(evaluator.evaluate().level == .unresponsive)
        #expect(evaluator.evaluate().level == .unresponsive)
        #expect(evaluator.evaluate().requests.isEmpty)
        clock.advance(.seconds(4))
        let next = evaluator.consume(.txWithoutRx(peer: silent, since: clock.now))
        #expect(next.requests == [.forceHandshakeWith(answered)] && next.level == .unresponsive)
        clock.advance(.seconds(15))
        #expect(evaluator.consume(.txWithoutRx(peer: silent, since: clock.now)).requests.isEmpty)
        #expect(evaluator.consume(.handshakeCompleted(peer: answered, at: Date())).level == .healthy)
        #expect(evaluator.evaluate().level == .healthy)
    }

    /// The silent server may send again on its old session: then its reports stop, and nothing says that the tunnel is down.
    @Test
    func `something received since the last failure event keeps the level until the next one`() throws {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        let answered = try PublicKey(rawValue: Data(repeating: 1, count: PublicKey.byteCount))
        let silent = try PublicKey(rawValue: Data(repeating: 2, count: PublicKey.byteCount))
        _ = evaluator.consume(.handshakeCompleted(peer: answered, at: Date()))
        clock.advance(.seconds(170))
        _ = evaluator.consume(.txWithoutRx(peer: silent, since: clock.now))
        clock.advance(.seconds(5))
        _ = evaluator.consume(.rx)
        clock.advance(.seconds(20))
        #expect(evaluator.evaluate().level == .healthy)
        #expect(evaluator.consume(.txWithoutRx(peer: silent, since: clock.now)).level == .unresponsive)
    }

    @Test
    func `a path change asks nobody for an answer that expired`() throws {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        let answered = try PublicKey(rawValue: Data(repeating: 1, count: PublicKey.byteCount))
        let silent = try PublicKey(rawValue: Data(repeating: 2, count: PublicKey.byteCount))
        _ = evaluator.consume(.handshakeCompleted(peer: answered, at: Date()))
        clock.advance(.seconds(170))
        _ = evaluator.consume(.txWithoutRx(peer: silent, since: clock.now))
        clock.advance(.seconds(11))
        #expect(evaluator.updatePath(.satisfied).requests.isEmpty)
    }

    @Test
    func `an old answer of an idle tunnel without failures expires nothing`() throws {
        let clock = TestHealthClock(); var evaluator = HealthEvaluator(clock: clock)
        let peer = try PublicKey(rawValue: Data(repeating: 1, count: PublicKey.byteCount))
        _ = evaluator.consume(.handshakeCompleted(peer: peer, at: Date()))
        clock.advance(.seconds(1800))
        #expect(evaluator.evaluate().level == .idle)
        #expect(evaluator.evaluate().requests.isEmpty)
    }

    @Test
    func `custom thresholds preserve the legacy initializer and control judgement`() {
        let clock = TestHealthClock()
        var thresholds = HealthThresholds(txWithoutRxWindow: .seconds(2), idleAfter: .seconds(5), unresponsiveWindows: 3)
        thresholds.probeGrace = .seconds(6); thresholds.recoveryWindow = .seconds(2)
        var evaluator = HealthEvaluator(clock: clock, thresholds: thresholds)
        _ = evaluator.consume(.txWithoutRx(since: .seconds(-2)))
        clock.advance(.seconds(4))
        #expect(evaluator.evaluate().level == .degraded(reason: "txWithoutRx"))
        clock.advance(.seconds(2))
        #expect(evaluator.evaluate().level == .unresponsive)
        _ = evaluator.consume(.rx); clock.advance(.seconds(2))
        #expect(evaluator.evaluate().level == .healthy)
        clock.advance(.seconds(5))
        #expect(evaluator.evaluate().level == .idle)
    }
}
