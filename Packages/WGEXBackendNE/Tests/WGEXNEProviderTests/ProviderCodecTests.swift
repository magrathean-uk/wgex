// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXNEProvider

private struct ProviderCodecTests {
    /// The documented limit (docs/architecture.md), written here so that the codec cannot move it unnoticed.
    private let limit = 256 * 1024

    @Test
    func `all messages and replies round trip with version one`() throws {
        let messages: [ProviderMessage] = [
            .status, .statistics, .reload(profileID: UUID()), .setTransport(.udp), .logs(since: Date(timeIntervalSince1970: 0)),
        ]
        for message in messages {
            let bytes = try ProviderCodec.encode(message)
            #expect(try ProviderCodec.decode(ProviderMessage.self, from: bytes) == message)
        }
        let replies: [ProviderReply] = [.ok, .status(.idle), .logs(["public event"]), .error(.timedOut), .statistics(TunnelStatistics(
            generation: 0, sampledAt: Date(timeIntervalSince1970: 0), interfaceName: nil, listenPort: nil, peers: [],
        ))]
        for reply in replies {
            #expect(try ProviderCodec.decode(ProviderReply.self, from: ProviderCodec.encode(reply)) == reply)
        }
    }

    @Test
    func `exactly 256 KiB is accepted`() throws {
        #expect(ProviderCodec.maximumBytes == limit)
        let overhead = try ProviderCodec.encode(ProviderReply.logs([""])).count
        let value = ProviderReply.logs([String(repeating: "x", count: limit - overhead)])
        let bytes = try ProviderCodec.encode(value)
        #expect(bytes.count == limit)
        #expect(try ProviderCodec.decode(ProviderReply.self, from: bytes) == value)
    }

    @Test
    func `size limit rejects inbound and outbound and unknown version rejects`() throws {
        let overhead = try ProviderCodec.encode(ProviderReply.logs([""])).count
        #expect(throws: ProviderCodec.Failure.oversized) {
            try ProviderCodec.encode(ProviderReply.logs([String(repeating: "x", count: limit - overhead + 1)]))
        }
        #expect(throws: ProviderCodec.Failure.oversized) {
            try ProviderCodec.decode(ProviderMessage.self, from: Data(repeating: 0, count: limit + 1))
        }
        let valid = try ProviderCodec.encode(ProviderMessage.status)
        let changed = Data(String(decoding: valid, as: UTF8.self).replacingOccurrences(of: "\"version\":1", with: "\"version\":2").utf8)
        #expect(throws: ProviderCodec.Failure.unsupportedVersion) { try ProviderCodec.decode(ProviderMessage.self, from: changed) }
    }
}
