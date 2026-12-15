// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import Testing
@testable import WGEXPairing

/// Golden bytes were cross-checked with an independent Python encoder of the same records.
private struct PairingV2CodecTests {
    private let sid = "12345678-1234-1234-1234-123456789abc"
    private let goldenQR = "wgex-pair://v2/12345678-1234-1234-1234-123456789abc/gcm3oZwHbtVqqoyUdM-aCFBoVE9FOIeKgE0aZfX-PB0"

    private var key: Data {
        get throws {
            try XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(repeating: 0x42, count: 32), publicKey: nil)
                .publicKey.rawRepresentation
        }
    }

    private var invitation: PairingInvitation {
        get throws { try PairingInvitation(sessionID: sid, publicKey: key) }
    }

    @Test
    func `fixed invitation has golden key digest and QR`() throws {
        #expect(try Data(SHA256.hash(data: key)) == pairingHex("7d710330a772125b75ce0175d359fb34 5afef6fa87a47596ccd75116ffb61056"))
        let value = try invitation
        #expect(value.digest == pairingHex("81c9b7a19c076ed56aaa8c9474cf9a08 5068544f4538878a804d1a65f5fe3c1d"))
        #expect(PairingQRCodec.encode(value.pin) == goldenQR)
        #expect(goldenQR.utf8.count == 95)
        #expect(try PairingQRCodec.decode(goldenQR) == value.pin)
    }

    @Test
    func `scanned pin verifies the revealed key before any context exists`() throws {
        let pin = try PairingQRCodec.decode(goldenQR)
        #expect(try pin.verify(sessionID: sid, publicKey: key) == invitation)
        let other = "87654321-4321-4321-4321-cba987654321"
        #expect(throws: PairingError.invalidSessionID) { _ = try pin.verify(sessionID: other, publicKey: key) }
        let substitute = try XWingMLKEM768X25519.PrivateKey.generate().publicKey.rawRepresentation
        #expect(throws: PairingError.authenticationFailed) { _ = try pin.verify(sessionID: sid, publicKey: substitute) }
        var noncanonical = try key; noncanonical[0] = 0xFF; noncanonical[1] |= 0x0F
        #expect(throws: PairingError.invalidKey) { _ = try pin.verify(sessionID: sid, publicKey: noncanonical) }
    }

    @Test
    func `invitation digest binds session and every key byte`() throws {
        let value = try invitation
        let other = try PairingInvitation(sessionID: "12345678-1234-1234-1234-123456789abd", publicKey: key)
        #expect(other.digest != value.digest)
        var flipped = try key; flipped[1215] ^= 1
        #expect(try PairingInvitation(sessionID: sid, publicKey: flipped).digest != value.digest)
    }

    @Test(arguments: ["wgex-pair://v1/", "wgex-pair://v3/", "wgex-pair://V2/", "wgex-pair://v02/"])
    func `QR rejects other versions as unsupported`(prefix: String) {
        let suffix = goldenQR.dropFirst("wgex-pair://v2/".count)
        #expect(throws: PairingError.unsupportedVersion) { _ = try PairingQRCodec.decode(prefix + suffix) }
    }

    @Test
    func `a recorded v1 QR is an unsupported version, never a pin`() throws {
        let v1 = try PairingV1Fixtures.qr()
        #expect(v1.hasPrefix("wgex-pair://v1/"))
        #expect(throws: PairingError.unsupportedVersion) { _ = try PairingQRCodec.decode(v1) }
    }

    @Test(arguments: ["https://v2/", "WGEX-PAIR://v2/", "wgex-pair:/v2/", "wgex-pair://v2//", "wgex-pair://v2"])
    func `QR rejects schemes and malformed paths`(prefix: String) {
        let suffix = goldenQR.dropFirst("wgex-pair://v2/".count)
        #expect(throws: PairingError.self) { _ = try PairingQRCodec.decode(prefix + suffix) }
    }

    @Test(arguments: ["/", "?q=x", "#f", "=", "%00", "\n", "/extra", "A"])
    func `QR rejects suffixes padding escaping and controls`(suffix: String) {
        #expect(throws: PairingError.self) { _ = try PairingQRCodec.decode(goldenQR + suffix) }
    }

    @Test
    func `QR rejects bad session IDs digest alphabet length and tail bits`() {
        let prefix = "wgex-pair://v2/\(sid)/"
        let digest = String(goldenQR.suffix(43))
        for bad in ["", String(digest.dropLast()), digest + "A", String(digest.dropLast()) + "+", String(digest.dropLast()) + "1"] {
            #expect(throws: PairingError.invalidQR) { _ = try PairingQRCodec.decode(prefix + bad) }
        }
        let upper = "wgex-pair://v2/\(sid.uppercased())/\(digest)"
        #expect(throws: PairingError.invalidSessionID) { _ = try PairingQRCodec.decode(upper) }
        #expect(throws: PairingError.invalidQR) { _ = try PairingQRCodec.decode(goldenQR + String(repeating: "A", count: 40)) }
    }

    @Test
    func `invitation rejects wrong session IDs and non-canonical keys`() throws {
        #expect(throws: PairingError.invalidSessionID) { _ = try PairingInvitation(sessionID: sid.uppercased(), publicKey: key) }
        for length in [0, 32, 1215, 1217] {
            #expect(throws: PairingError.invalidKey) { _ = try PairingInvitation(sessionID: sid, publicKey: Data(count: length)) }
        }
        var coefficient = try key; coefficient[1150] = 0xFF; coefficient[1151] = 0xFF
        #expect(throws: PairingError.invalidKey) { _ = try PairingInvitation(sessionID: sid, publicKey: coefficient) }
        var zeroX25519 = try key; zeroX25519.replaceSubrange(1184 ..< 1216, with: Data(count: 32))
        #expect(throws: PairingError.invalidKey) { _ = try PairingInvitation(sessionID: sid, publicKey: zeroX25519) }
        #expect(throws: PairingError.invalidKey) { _ = try PairingPublicKey.validated(zeroX25519) }
        #expect(try PairingPublicKey.validated(key).rawRepresentation == key)
    }

    @Test
    func `modulus check accepts q minus one and rejects q in both packed positions`() throws {
        // Coefficients 3328 (low) and 3328 (high) pack as 00 0D D0; 3329 in each position as 01 0D 00 and 00 10 D0.
        var edge = try key; edge.replaceSubrange(0 ..< 3, with: [0x00, 0x0D, 0xD0])
        #expect(PairingPublicKey.isCanonical(edge))
        var low = edge; low.replaceSubrange(0 ..< 3, with: [0x01, 0x0D, 0x00])
        #expect(!PairingPublicKey.isCanonical(low))
        var high = edge; high.replaceSubrange(0 ..< 3, with: [0x00, 0x10, 0xD0])
        #expect(!PairingPublicKey.isCanonical(high))
    }

    @Test
    func `messages encode to golden frames`() throws {
        let golden: [(PairingMessage, String)] = try [
            (
                PairingMessage(.hello, [Data([1]), Data(sid.utf8), Data(repeating: 0x11, count: 32)]),
                "00000053020100000001010000002431323334353637382d313233342d313233342d313233342d313233343536373839616263"
                    + "00000020" + String(repeating: "11", count: 32),
            ),
            (
                PairingMessage(.hello, [Data([2]), Data(), Data(repeating: 0x11, count: 32)]),
                "0000002f020100000001020000000000000020" + String(repeating: "11", count: 32),
            ),
            (
                PairingMessage(.keyCommit, [Data(sid.utf8), Data(repeating: 0x22, count: 32)]),
                "0000004e02020000002431323334353637382d313233342d313233342d313233342d313233343536373839616263"
                    + "00000020" + String(repeating: "22", count: 32),
            ),
            (PairingMessage(.keyCommitAck, []), "000000020203"),
            (
                PairingMessage(.sasCommit, [Data(repeating: 0x33, count: 32)]),
                "000000260206" + "00000020" + String(repeating: "33", count: 32),
            ),
            (
                PairingMessage(.confirm, [Data(repeating: 0x44, count: 32)]),
                "000000260208" + "00000020" + String(repeating: "44", count: 32),
            ),
        ]
        for (message, frame) in golden {
            let encoded = try PairingFrame.encode(message.encoded())
            #expect(encoded == pairingHex(frame))
            #expect(try PairingMessage.decode(PairingFrame.decode(encoded)) == message)
        }
    }

    @Test
    func `reveal carries the full key in a 1302-byte golden frame`() throws {
        let reveal = try PairingMessage(.reveal, [Data(sid.utf8), key, Data(repeating: 0x55, count: 32)])
        let frame = try PairingFrame.encode(reveal.encoded())
        #expect(frame.count == 1302)
        #expect(Data(SHA256.hash(data: frame)) == pairingHex("610ee17781c7b1a06e365d294dceef8e b0e49d7901f9dbb569406395557a628f"))
        #expect(try PairingMessage.decode(PairingFrame.decode(frame)) == reveal)
    }

    @Test
    func `every kind round trips at its exact sizes`() throws {
        for message in try validMessages() {
            #expect(try PairingMessage.decode(message.encoded()) == message)
            #expect(try PairingMessage.decode(message.encoded(), expecting: [message.kind]) == message)
        }
    }

    @Test
    func `decoder rejects other versions before reading anything else`() throws {
        let body = try PairingMessage(.confirm, [Data(repeating: 1, count: 32)]).encoded()
        for version: UInt8 in [0, 1, 3, 0xFF] {
            var altered = body; altered[0] = version
            #expect(throws: PairingError.unsupportedVersion) { _ = try PairingMessage.decode(altered) }
            #expect(throws: PairingError.unsupportedVersion) { _ = try PairingMessage.decode(Data([version])) }
        }
        for v1 in try PairingV1Fixtures.all() {
            #expect(throws: PairingError.unsupportedVersion) { _ = try PairingMessage.decode(v1) }
        }
    }

    @Test
    func `decoder rejects empty unknown kinds and broken field framing`() throws {
        #expect(throws: PairingError.malformedMessage) { _ = try PairingMessage.decode(Data()) }
        #expect(throws: PairingError.malformedMessage) { _ = try PairingMessage.decode(Data([2])) }
        for kind: UInt8 in [0, 11, 0xFF] {
            #expect(throws: PairingError.malformedMessage) { _ = try PairingMessage.decode(Data([2, kind])) }
        }
        let body = try PairingMessage(.confirm, [Data(repeating: 1, count: 32)]).encoded()
        for broken in [body.dropLast(), body + Data([0]), body + Data([0, 0, 0, 0]), body.prefix(5)] {
            #expect(throws: PairingError.malformedMessage) { _ = try PairingMessage.decode(Data(broken)) }
        }
        var lying = body; lying[5] = 0x21
        #expect(throws: PairingError.malformedMessage) { _ = try PairingMessage.decode(lying) }
        let fourFields = Data([2, 2]) + Data(repeating: 0, count: 16)
        #expect(throws: PairingError.malformedMessage) { _ = try PairingMessage.decode(fourFields) }
        #expect(throws: PairingError.frameOverflow) {
            _ = try PairingMessage.decode(Data([2, 9]) + Data(count: PairingFrame.maximumLength))
        }
    }

    @Test
    func `every kind rejects a field one byte short long or missing`() throws {
        for message in try validMessages() {
            for index in message.fields.indices {
                var short = message.fields; short[index] = short[index].dropLast()
                var long = message.fields; long[index].append(0)
                var missing = message.fields; missing.remove(at: index)
                // A sealed profile has a range, not one size, so only its lower bound is probed here.
                let candidates = (message.kind == .sealedProfile ? [] : [long]) + [missing]
                for fields in candidates + (message.fields[index].isEmpty ? [] : [short]) {
                    #expect(throws: PairingError.self) { _ = try PairingMessage(message.kind, fields) }
                }
            }
            #expect(throws: PairingError.self) { _ = try PairingMessage(message.kind, message.fields + [Data([1])]) }
        }
    }

    @Test
    func `hello binds mode to the presence of a session ID`() throws {
        let nonce = Data(repeating: 1, count: 32)
        #expect(throws: PairingError.malformedMessage) { _ = try PairingMessage(.hello, [Data([1]), Data(), nonce]) }
        #expect(throws: PairingError.malformedMessage) { _ = try PairingMessage(.hello, [Data([2]), Data(sid.utf8), nonce]) }
        #expect(throws: PairingError.malformedMessage) { _ = try PairingMessage(.hello, [Data([3]), Data(), nonce]) }
        #expect(throws: PairingError.invalidSessionID) {
            _ = try PairingMessage(.hello, [Data([1]), Data(sid.uppercased().utf8), nonce])
        }
        #expect(try PairingMessage(.hello, [Data([1]), Data(sid.utf8), nonce]).mode == .qr)
        #expect(try PairingMessage(.hello, [Data([2]), Data(), nonce]).mode == .manual)
    }

    @Test
    func `session IDs and keys are checked inside commit and reveal`() throws {
        let bad = Data("12345678-1234-1234-1234-123456789ABC".utf8)
        #expect(throws: PairingError.invalidSessionID) { _ = try PairingMessage(.keyCommit, [bad, Data(count: 32)]) }
        #expect(throws: PairingError.invalidSessionID) { _ = try PairingMessage(.reveal, [bad, key, Data(count: 32)]) }
        var noncanonical = try key; noncanonical[0] = 0xFF; noncanonical[1] = 0xFF
        #expect(throws: PairingError.invalidKey) { _ = try PairingMessage(.reveal, [Data(sid.utf8), noncanonical, Data(count: 32)]) }
    }

    @Test
    func `sealed profile keeps v1's plaintext ceiling`() throws {
        #expect(PairingProtocol.maximumProfileLength == PairingFrame.maximumProfileLength)
        let largest = Data(count: PairingProtocol.maximumProfileLength + PairingProtocol.tagLength)
        let message = try PairingMessage(.sealedProfile, [largest])
        #expect(try message.encoded().count == PairingFrame.maximumLength)
        #expect(throws: PairingError.malformedMessage) { _ = try PairingMessage(.sealedProfile, [largest + Data([0])]) }
        #expect(throws: PairingError.malformedMessage) { _ = try PairingMessage(.sealedProfile, [Data(count: 16)]) }
    }

    @Test
    func `expected kinds are enforced after decoding`() throws {
        let hello = try PairingMessage(.hello, [Data([2]), Data(), Data(repeating: 1, count: 32)]).encoded()
        #expect(throws: PairingError.unexpectedMessage) { _ = try PairingMessage.decode(hello, expecting: [.reveal, .keyCommit]) }
        #expect(try PairingMessage.decode(hello, expecting: [.hello]).kind == .hello)
    }

    private func validMessages() throws -> [PairingMessage] {
        let digest = Data(repeating: 9, count: 32)
        return try [
            PairingMessage(.hello, [Data([1]), Data(sid.utf8), digest]),
            PairingMessage(.hello, [Data([2]), Data(), digest]),
            PairingMessage(.keyCommit, [Data(sid.utf8), digest]),
            PairingMessage(.keyCommitAck, []),
            PairingMessage(.reveal, [Data(sid.utf8), key, digest]),
            PairingMessage(.encapsulation, [Data(repeating: 7, count: 1120)]),
            PairingMessage(.sasCommit, [digest]),
            PairingMessage(.sasReveal, [digest]),
            PairingMessage(.confirm, [digest]),
            PairingMessage(.sealedProfile, [Data(repeating: 5, count: 17)]),
            PairingMessage(.receipt, [digest]),
        ]
    }
}

package func pairingHex(_ text: String) -> Data {
    let digits = Array(text.filter(\.isHexDigit).utf8)
    return Data(stride(from: 0, to: digits.count, by: 2).map {
        UInt8(String(decoding: digits[$0 ..< $0 + 2], as: UTF8.self), radix: 16) ?? 0
    })
}
