// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import WGEXPairing

/// Pairing v2 seeds: one valid LAN message of every kind and valid compact QR invitations, plus negative controls
/// that every decoder must reject (recorded v1 frames, other version bytes, fields one byte off, a non-canonical key).
/// The X-Wing key comes from a fixed public seed and is not a WGEX identity.
package enum PairingSeeds {
    private static let sessionID = "12345678-1234-1234-1234-123456789abc"
    private static let keyLength = 1216
    private static let encapsulationLength = 1120

    private static var tvKey: Data {
        get throws {
            try XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(repeating: 0x42, count: 32), publicKey: nil)
                .publicKey.rawRepresentation
        }
    }

    package static func messages() throws -> [[UInt8]] {
        let sid = Data(sessionID.utf8); let value = Data(repeating: 0x11, count: 32)
        let messages: [PairingMessage] = try [
            PairingMessage(.hello, [Data([PairingMode.qr.rawValue]), sid, value]),
            PairingMessage(.hello, [Data([PairingMode.manual.rawValue]), Data(), value]),
            PairingMessage(.keyCommit, [sid, value]),
            PairingMessage(.keyCommitAck, []),
            PairingMessage(.reveal, [sid, tvKey, value]),
            PairingMessage(.encapsulation, [Data(repeating: 0x22, count: encapsulationLength)]),
            PairingMessage(.sasCommit, [value]),
            PairingMessage(.sasReveal, [value]),
            PairingMessage(.confirm, [value]),
            PairingMessage(.sealedProfile, [Data(repeating: 0x33, count: 17)]),
            PairingMessage(.sealedProfile, [Data(repeating: 0x33, count: PairingFrame.maximumProfileLength + 16)]),
            PairingMessage(.receipt, [value]),
        ]
        return try messages.map { try Array($0.encoded()) }
    }

    package static func invitations() throws -> [[UInt8]] {
        let first = try PairingInvitation(sessionID: sessionID, publicKey: tvKey)
        let second = try PairingInvitation(sessionID: "00000000-0000-4000-8000-000000000000", publicKey: tvKey)
        return [first, second].map { Array(PairingQRCodec.encode($0.pin).utf8) }
    }

    /// Inputs each decoder must reject, keyed by target.
    package static func controls(_ root: URL) throws -> [String: [[UInt8]]] {
        let directory = root.appendingPathComponent("Tests/Fixtures/pairing/v1")
        var pairing: [[UInt8]] = []
        for stream in ["manual-from-sender", "manual-from-tv", "qr-from-sender", "qr-from-tv"] {
            let bytes = try Array(Data(contentsOf: directory.appendingPathComponent("\(stream).bin")))
            var cursor = 0
            while cursor + 4 <= bytes.count {
                let length = bytes[cursor ..< cursor + 4].reduce(0) { $0 << 8 | Int($1) }
                pairing.append(Array(bytes[cursor + 4 ..< cursor + 4 + length])); cursor += 4 + length
            }
        }
        let valid = try messages()
        for version: UInt8 in [0, 1, 3, 0xFF] {
            var altered = valid[0]; altered[0] = version; pairing.append(altered)
        }
        let sid = Array(Data(sessionID.utf8))
        let value = [UInt8](repeating: 0x11, count: 32)
        let key = try Array(tvKey)
        var outOfRange = key; outOfRange[0] = 0xFF; outOfRange[1] |= 0x0F // First ML-KEM coefficient 4095 >= q.
        pairing += [
            raw(4, [sid, Array(key.dropLast()), value]), raw(4, [sid, key + [0], value]), raw(4, [sid, outOfRange, value]),
            raw(5, [[UInt8](repeating: 0x22, count: encapsulationLength - 1)]),
            raw(6, [Array(value.dropLast())]), raw(6, [value + [0]]),
            raw(9, [[UInt8](repeating: 0x33, count: 16)]), raw(1, [[1], sid, value, value]),
            raw(9, [[UInt8](repeating: 0x33, count: PairingFrame.maximumProfileLength + 17)]),
        ]
        let v1QR = try Array(Data(contentsOf: directory.appendingPathComponent("qr-invitation.txt")))
        let qr = try invitations()[0]
        let text = String(decoding: qr, as: UTF8.self)
        let alterations = [
            text.replacingOccurrences(of: "://v2/", with: "://v3/"), text.replacingOccurrences(of: "://v2/", with: "://v1/"),
            String(text.dropLast()), text + "A", text + "=", text.uppercased(),
        ]
        return ["pairing": pairing, "qr": [v1QR] + alterations.map { Array($0.utf8) }]
    }

    /// Version 2, a kind byte and UInt32 big-endian length-prefixed fields, with no validation.
    private static func raw(_ kind: UInt8, _ fields: [[UInt8]]) -> [UInt8] {
        var bytes: [UInt8] = [2, kind]
        for field in fields {
            let count = UInt32(field.count)
            bytes += [
                UInt8(count >> 24),
                UInt8(truncatingIfNeeded: count >> 16),
                UInt8(truncatingIfNeeded: count >> 8),
                UInt8(truncatingIfNeeded: count),
            ] + field
        }
        return bytes
    }
}
