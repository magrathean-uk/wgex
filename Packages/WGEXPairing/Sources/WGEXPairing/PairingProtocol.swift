// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation

public enum PairingError: Error, Sendable, Equatable {
    case invalidTransition, expired, attemptsExhausted, closed, cancelled
    case invalidQR, unsupportedVersion, invalidSessionID, invalidKey
    case malformedMessage, unexpectedMessage, frameOverflow, truncatedFrame
    case commitmentMismatch, authenticationFailed, sasMismatch, rejected
    case invalidProfile, overwriteRejected, storageFailed, networkUnavailable
}

public enum PairingMode: UInt8, Sendable { case qr = 1, manual = 2 }

public enum PairingFrame {
    public static let maximumLength = 64 * 1024
    /// The encrypted frame includes version, kind, field length and the AEAD tag.
    public static let maximumProfileLength = maximumLength - 6 - 16

    package static func lengthBytes(_ length: Int) -> Data {
        Data([
            UInt8(truncatingIfNeeded: length >> 24),
            UInt8(truncatingIfNeeded: length >> 16),
            UInt8(truncatingIfNeeded: length >> 8),
            UInt8(truncatingIfNeeded: length),
        ])
    }

    public static func encode(_ body: Data) throws(PairingError) -> Data {
        guard !body.isEmpty, body.count <= maximumLength else { throw .frameOverflow }
        return lengthBytes(body.count) + body
    }

    public static func decode(_ frame: Data) throws(PairingError) -> Data {
        guard frame.count >= 4 else { throw .truncatedFrame }
        let length = frame.prefix(4).reduce(0) { $0 << 8 | Int($1) }
        guard length > 0, length <= maximumLength else { throw .frameOverflow }
        guard frame.count == length + 4 else { throw .truncatedFrame }
        return Data(frame.dropFirst(4))
    }
}

// Pairing protocol version 2 wire format. It is the only LAN version: every decoder rejects any other version byte
// first, and nothing here can parse, build or fall back to version 1.

package enum PairingProtocol {
    package static let version: UInt8 = 2
    package static let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
    package static let kem = HPKE.KEM.XWingMLKEM768X25519
    package static let publicKeyLength = 1216
    package static let encapsulationLength = 1120
    package static let nonceLength = 32
    package static let digestLength = 32
    package static let sessionIDLength = 36
    package static let tagLength = 16
    package static let maximumQRLength = 128
    /// Version, kind, one field length and the AEAD tag around the sealed wg-quick text; equals `PairingFrame.maximumProfileLength`.
    package static let maximumProfileLength = PairingFrame.maximumLength - 6 - tagLength
}

/// Canonical, length-delimited records used for digests, commitments, HPKE info and exporter contexts.
package enum PairingEncoding {
    /// Every field, the label first, is prefixed with its UInt32 big-endian length.
    package static func record(_ label: String, _ fields: [Data]) -> Data {
        var data = Data()
        for field in [Data(label.utf8)] + fields {
            data.append(PairingFrame.lengthBytes(field.count)); data.append(field)
        }
        return data
    }

    package static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Strict unpadded base64url: alphabet only, exact length and zero tail bits (re-encoding must match).
    package static func decodeBase64URL(_ text: String, byteCount: Int) -> Data? {
        guard text.utf8.count == (byteCount * 4 + 2) / 3, text.utf8.allSatisfy({
            (65 ... 90).contains($0) || (97 ... 122).contains($0) || (48 ... 57).contains($0) || $0 == 45 || $0 == 95
        }) else { return nil }
        var standard = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.utf8.count % 4) % 4)
        guard let data = Data(base64Encoded: standard), data.count == byteCount, base64URL(data) == text else { return nil }
        return data
    }

    /// A canonical lowercase UUID string.
    package static func validID(_ value: String) -> Bool {
        value.utf8.count == PairingProtocol.sessionIDLength && UUID(uuidString: value)?.uuidString.lowercased() == value
    }

    /// Equal length and contents, without an early exit on the first differing byte.
    package static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        lhs.count == rhs.count && zip(lhs, rhs).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }

    package static func validSessionID(_ value: Data) -> Bool {
        value.count == PairingProtocol.sessionIDLength && PairingEncoding.validID(String(decoding: value, as: UTF8.self))
    }
}

/// X-Wing public keys as carried in the LAN Reveal (HPKE serialisation, which equals the raw form).
package enum PairingPublicKey {
    private static let modulus = 3329
    private static let mlkemPolynomialBytes = 1152
    private static let mlkemKeyBytes = 1184

    /// CryptoKit imports out-of-range ML-KEM coefficients and an all-zero X25519 half without complaint and fails
    /// only at encapsulation, so the codec checks the FIPS 203 modulus and the X25519 half itself.
    package static func isCanonical(_ data: Data) -> Bool {
        guard data.count == PairingProtocol.publicKeyLength else { return false }
        return data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            for offset in stride(from: 0, to: mlkemPolynomialBytes, by: 3) {
                let low = Int(bytes[offset]) | Int(bytes[offset + 1] & 0x0F) << 8
                let high = Int(bytes[offset + 1] >> 4) | Int(bytes[offset + 2]) << 4
                guard low < modulus, high < modulus else { return false }
            }
            return bytes[mlkemKeyBytes ..< PairingProtocol.publicKeyLength].contains { $0 != 0 }
        }
    }

    package static func validated(_ data: Data) throws(PairingError) -> XWingMLKEM768X25519.PublicKey {
        guard isCanonical(data) else { throw .invalidKey }
        do {
            let key = try XWingMLKEM768X25519.PublicKey(data, kem: PairingProtocol.kem)
            guard try key.hpkeRepresentation(kem: PairingProtocol.kem) == data else { throw PairingError.invalidKey }
            return key
        } catch { throw .invalidKey }
    }
}

/// The TV's full v2 invitation, known to the TV and learned by the sender from the LAN Reveal.
public struct PairingInvitation: Sendable, Equatable {
    package static let qrDomain = "wgex-pair-qr v2"

    public let sessionID: String
    public let publicKey: Data

    public init(sessionID: String, publicKey: Data) throws(PairingError) {
        guard PairingEncoding.validID(sessionID) else { throw .invalidSessionID }
        guard PairingPublicKey.isCanonical(publicKey) else { throw .invalidKey }
        self.sessionID = sessionID; self.publicKey = publicKey
    }

    /// SHA-256 of the canonical invitation record: QR domain, version, session ID and HPKE-encoded key.
    public var digest: Data {
        Data(SHA256.hash(data: PairingEncoding.record(Self.qrDomain, [
            Data([PairingProtocol.version]), Data(sessionID.utf8), publicKey,
        ])))
    }

    public var pin: PairingQRPin {
        PairingQRPin(checkedSessionID: sessionID, digest: digest)
    }
}

/// What a scanned v2 QR pins: the session and a digest of the full invitation, never the key itself.
public struct PairingQRPin: Sendable, Equatable {
    public let sessionID: String
    public let digest: Data

    public init(sessionID: String, digest: Data) throws(PairingError) {
        guard PairingEncoding.validID(sessionID) else { throw .invalidSessionID }
        guard digest.count == PairingProtocol.digestLength else { throw .invalidQR }
        self.sessionID = sessionID; self.digest = digest
    }

    fileprivate init(checkedSessionID: String, digest: Data) {
        sessionID = checkedSessionID; self.digest = digest
    }

    /// Checks a Reveal's session and key against the scan before any sender HPKE context exists.
    package func verify(sessionID: String, publicKey: Data) throws(PairingError) -> PairingInvitation {
        guard sessionID == self.sessionID else { throw .invalidSessionID }
        let invitation = try PairingInvitation(sessionID: sessionID, publicKey: publicKey)
        guard PairingEncoding.constantTimeEqual(invitation.digest, digest) else { throw .authenticationFailed }
        return invitation
    }
}

/// `wgex-pair://v2/<lowercase UUID>/<unpadded base64url SHA-256>`: 95 ASCII bytes, opaque scanner data.
public enum PairingQRCodec {
    private static let scheme = "wgex-pair://"

    public static func encode(_ pin: PairingQRPin) -> String {
        "\(scheme)v2/\(pin.sessionID)/\(PairingEncoding.base64URL(pin.digest))"
    }

    public static func decode(_ scannedText: String) throws(PairingError) -> PairingQRPin {
        guard scannedText.utf8.count <= PairingProtocol.maximumQRLength, scannedText.hasPrefix(scheme) else { throw .invalidQR }
        let parts = scannedText.dropFirst(scheme.utf8.count).split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw .invalidQR }
        guard parts[0] == "v2" else { throw .unsupportedVersion }
        guard let digest = PairingEncoding.decodeBase64URL(String(parts[2]), byteCount: PairingProtocol.digestLength)
        else { throw .invalidQR }
        return try PairingQRPin(sessionID: String(parts[1]), digest: digest)
    }
}

/// Canonical v2 LAN messages: version 2, kind, then UInt32-length-prefixed fields of exact sizes.
/// Decoding depends only on the bytes, never on session state; callers name the kinds they accept.
public struct PairingMessage: Sendable, Equatable {
    public enum Kind: UInt8, Sendable, CaseIterable {
        /// Sender: mode, session ID (QR mode) or empty (manual), connection nonce.
        case hello = 1
        /// TV, manual mode: session ID and the commitment to its key and challenge.
        case keyCommit
        /// Sender, manual mode: no fields.
        case keyCommitAck
        /// TV: session ID, X-Wing public key, challenge.
        case reveal
        /// Sender: the HPKE encapsulation.
        case encapsulation
        /// Either side: commitment to its SAS nonce.
        case sasCommit
        /// Either side: its SAS nonce.
        case sasReveal
        /// Either side: role-bound confirmation MAC.
        case confirm
        /// Sender: the single AEAD ciphertext of the wg-quick profile.
        case sealedProfile
        /// TV: receipt MAC over the transcript through the sealed profile.
        case receipt
    }

    private static let maximumFields = 3

    public let kind: Kind
    public let fields: [Data]

    public init(_ kind: Kind, _ fields: [Data]) throws(PairingError) {
        self.kind = kind; self.fields = fields
        try validate()
    }

    public var mode: PairingMode? {
        kind == .hello ? fields[0].first.flatMap(PairingMode.init(rawValue:)) : nil
    }

    public func encoded() throws(PairingError) -> Data {
        var data = Data([PairingProtocol.version, kind.rawValue])
        for field in fields {
            data.append(PairingFrame.lengthBytes(field.count)); data.append(field)
        }
        guard data.count <= PairingFrame.maximumLength else { throw .frameOverflow }
        return data
    }

    public static func decode(_ data: Data, expecting kinds: Set<Kind>) throws(PairingError) -> PairingMessage {
        let message = try decode(data)
        guard kinds.contains(message.kind) else { throw .unexpectedMessage }
        return message
    }

    public static func decode(_ data: Data) throws(PairingError) -> PairingMessage {
        guard data.count <= PairingFrame.maximumLength else { throw .frameOverflow }
        let bytes = Array(data)
        guard let version = bytes.first else { throw .malformedMessage }
        guard version == PairingProtocol.version else { throw .unsupportedVersion }
        guard bytes.count >= 2, let kind = Kind(rawValue: bytes[1]) else { throw .malformedMessage }
        var cursor = 2; var fields: [Data] = []
        while cursor < bytes.count {
            guard fields.count < maximumFields, bytes.count - cursor >= 4 else { throw .malformedMessage }
            let length = bytes[cursor ..< cursor + 4].reduce(0) { $0 << 8 | Int($1) }; cursor += 4
            guard length <= bytes.count - cursor else { throw .malformedMessage }
            fields.append(Data(bytes[cursor ..< cursor + length])); cursor += length
        }
        return try PairingMessage(kind, fields)
    }

    private func validate() throws(PairingError) {
        let sizes = fields.map(\.count)
        switch kind {
        case .hello: try validateHello(sizes)
        case .keyCommit: try require(sizes == [PairingProtocol.sessionIDLength, PairingProtocol.digestLength])
        case .keyCommitAck: try require(sizes.isEmpty)
        case .reveal: try require(sizes == [PairingProtocol.sessionIDLength, PairingProtocol.publicKeyLength, PairingProtocol.nonceLength])
        case .encapsulation: try require(sizes == [PairingProtocol.encapsulationLength])
        case .sasCommit, .confirm, .receipt: try require(sizes == [PairingProtocol.digestLength])
        case .sasReveal: try require(sizes == [PairingProtocol.nonceLength])
        case .sealedProfile:
            try require(
                sizes.count == 1 && sizes[0] > PairingProtocol.tagLength
                    && sizes[0] <= PairingProtocol.maximumProfileLength + PairingProtocol.tagLength,
            )
        }
        if kind == .keyCommit || kind == .reveal, !PairingEncoding.validSessionID(fields[0]) {
            throw .invalidSessionID
        }
        if kind == .reveal, !PairingPublicKey.isCanonical(fields[1]) {
            throw .invalidKey
        }
    }

    private func validateHello(_ sizes: [Int]) throws(PairingError) {
        guard sizes.count == 3, sizes[0] == 1, let mode = fields[0].first.flatMap(PairingMode.init(rawValue:)),
              sizes[1] == (mode == .qr ? PairingProtocol.sessionIDLength : 0), sizes[2] == PairingProtocol.nonceLength
        else { throw .malformedMessage }
        if mode == .qr, !PairingEncoding.validSessionID(fields[1]) {
            throw .invalidSessionID
        }
    }

    private func require(_ condition: Bool) throws(PairingError) {
        guard condition else { throw .malformedMessage }
    }
}
