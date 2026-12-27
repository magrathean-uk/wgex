// SPDX-License-Identifier: MIT
import Testing

package extension AsyncStream.Iterator where Element: Equatable & Sendable {
    /// Drops elements up to and including `element`, and throws when the stream ends first. A cancelled task reads `nil` from
    /// a stream at once and every time, so a loop that only compares the elements never ends once the time limit of a suite
    /// has cancelled its test: it keeps a processor busy and holds the whole test run.
    mutating func skip(through element: Element) async throws {
        while let next = await next(isolation: #isolation) {
            if next == element {
                return
            }
        }
        throw StreamEndedEarly(expected: "\(element)")
    }
}

package struct StreamEndedEarly: Error, CustomStringConvertible {
    package let expected: String
    package var description: String {
        "The stream ended, or the time limit cancelled the test, before \(expected) arrived"
    }
}

@Suite(.timeLimit(.minutes(1)))
private struct StreamWaitTests {
    @Test
    func `a cancelled wait for a stream element ends with an error`() async {
        let (stream, continuation) = AsyncStream<Int>.makeStream()
        let wait = Task {
            var iterator = stream.makeAsyncIterator()
            try await iterator.skip(through: 2)
        }
        continuation.yield(1)
        wait.cancel()
        await #expect(throws: StreamEndedEarly.self) { try await wait.value }
        continuation.finish()
    }

    @Test(arguments: [true, false])
    func `a gate released before its caller arrives lets that caller through`(cancellable: Bool) async {
        let parking = Parking()
        let (arrivals, sink) = AsyncStream<Void>.makeStream()
        parking.release()
        await parking.park(cancellable: cancellable) { sink.yield(()) }
        sink.finish()
        var arrived = 0
        for await _ in arrivals {
            arrived += 1
        }
        #expect(arrived == 1)
    }

    @Test
    func `a wait for a condition ends when its test is cancelled`() async {
        let wait = Task { await eventually { false } }
        wait.cancel()
        await wait.value
    }
}
