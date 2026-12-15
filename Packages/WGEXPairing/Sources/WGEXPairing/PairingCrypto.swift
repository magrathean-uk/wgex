// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation

// Pairing v2 authentication context: transcript, bindings, commitments, SAS and confirmation keys.

package enum PairingRole: String, Sendable, CaseIterable {
    case sender, tv
}

/// Version, mode and session every v2 derivation is bound to.
package struct PairingBinding: Sendable, Equatable {
    package let mode: PairingMode
    package let sessionID: String

    package init(mode: PairingMode, sessionID: String) throws(PairingError) {
        guard PairingEncoding.validID(sessionID) else { throw .invalidSessionID }
        self.mode = mode; self.sessionID = sessionID
    }

    fileprivate func record(_ label: String, _ fields: [Data]) -> Data {
        PairingEncoding.record(label, [Data([PairingProtocol.version, mode.rawValue]), Data(sessionID.utf8)] + fields)
    }
}

/// Running SHA-256 over a mode-specific v2 domain prefix and every framed message in order.
package struct PairingTranscript: Sendable {
    private var hasher = SHA256()

    package init(mode: PairingMode) {
        hasher.update(data: PairingEncoding.record("wgex-pair-transcript v2", [Data([PairingProtocol.version, mode.rawValue])]))
    }

    package var digest: Data {
        Data(hasher.finalize())
    }

    package mutating func append(_ message: PairingMessage) throws(PairingError) {
        try hasher.update(data: PairingFrame.encode(message.encoded()))
    }
}

/// The HPKE exporter, abstracted so deterministic fixtures can stand in for a live context.
package protocol PairingExporting {
    func exportSecret(context: some DataProtocol, outputByteCount: Int) throws -> SymmetricKey
}

extension HPKE.Sender: PairingExporting {}
extension HPKE.Recipient: PairingExporting {}

/// Exporter-derived material for one v2 context, after both SAS nonces are revealed.
package struct PairingKeys: Sendable {
    package let shortAuthenticationString: String
    package let senderConfirmation: SymmetricKey
    package let tvConfirmation: SymmetricKey
    package let receipt: SymmetricKey

    /// `transcript` is the digest after both SAS reveals; every label is v2-specific.
    package init(exporter: some PairingExporting, binding: PairingBinding, transcript: Data) throws(PairingError) {
        func export(_ label: String, _ count: Int = 32) throws(PairingError) -> SymmetricKey {
            do { return try exporter.exportSecret(context: binding.record(label, [transcript]), outputByteCount: count) }
            catch { throw .authenticationFailed }
        }
        let sasBytes = try export("wgex-pair-sas v2", PairingCrypto.sasExportLength).withUnsafeBytes { Data($0) }
        guard let sas = PairingCrypto.sasDigits(sasBytes) else { throw .authenticationFailed }
        shortAuthenticationString = sas
        senderConfirmation = try export("wgex-pair-confirm-sender v2")
        tvConfirmation = try export("wgex-pair-confirm-tv v2")
        receipt = try export("wgex-pair-receipt v2")
    }

    fileprivate func confirmationKey(_ role: PairingRole) -> SymmetricKey {
        role == .sender ? senderConfirmation : tvConfirmation
    }
}

package enum PairingCrypto {
    package static let suiteLabel = "XWingMLKEM768X25519_SHA256_AES_GCM_256"
    /// Eight 32-bit candidates; all eight fall in the rejected tail with probability below 2^-96.
    package static let sasExportLength = 32
    /// Largest multiple of 10^6 not above 2^32: candidates at or above it are rejected, so each code is exactly as likely.
    package static let sasCandidateLimit: UInt32 = 4_294_000_000

    /// Manual mode: binds the TV's key and fresh challenge to the transcript through Hello.
    package static func keyCommitment(_ binding: PairingBinding, transcript: Data, tvKey: Data, challenge: Data) -> Data {
        Data(SHA256.hash(data: binding.record("wgex-pair-key-commit v2", [transcript, tvKey, challenge])))
    }

    /// HPKE `info`: suite, ordered roles (HPKE sender, then recipient), mode, session and the transcript through Reveal.
    package static func hpkeInfo(_ binding: PairingBinding, transcript: Data) -> Data {
        binding.record("wgex-pair-hpke v2", [
            Data(suiteLabel.utf8), Data(PairingRole.sender.rawValue.utf8), Data(PairingRole.tv.rawValue.utf8), transcript,
        ])
    }

    /// Binds a SAS nonce to its role and the transcript through the encapsulation.
    package static func sasCommitment(_ role: PairingRole, _ binding: PairingBinding, transcript: Data, nonce: Data) -> Data {
        Data(SHA256.hash(data: binding.record("wgex-pair-sas-commit v2", [Data(role.rawValue.utf8), transcript, nonce])))
    }

    /// First 32-bit big-endian candidate below the limit, reduced mod 10^6 and zero-padded; nil if none qualifies.
    package static func sasDigits(_ bytes: Data) -> String? {
        let bytes = Array(bytes)
        for offset in stride(from: 0, to: bytes.count - 3, by: 4) {
            let candidate = bytes[offset ..< offset + 4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            guard candidate < sasCandidateLimit else { continue }
            let decimal = String(candidate % 1_000_000)
            return String(repeating: "0", count: 6 - decimal.count) + decimal
        }
        return nil
    }

    /// Confirmation from `role` over the transcript preceding its confirm message.
    package static func confirmation(_ keys: PairingKeys, role: PairingRole, binding: PairingBinding, transcript: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(
            for: binding.record("wgex-pair-confirm v2", [Data(role.rawValue.utf8), transcript]),
            using: keys.confirmationKey(role),
        ))
    }

    package static func verifyConfirmation(
        _ mac: Data, keys: PairingKeys, role: PairingRole, binding: PairingBinding, transcript: Data,
    ) throws(PairingError) {
        let message = binding.record("wgex-pair-confirm v2", [Data(role.rawValue.utf8), transcript])
        guard HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: message, using: keys.confirmationKey(role))
        else { throw .authenticationFailed }
    }

    /// AAD for the single sealed profile: version, mode, session and the transcript through both confirmations.
    package static func profileAAD(_ binding: PairingBinding, transcript: Data) -> Data {
        binding.record("wgex-pair-profile v2", [transcript])
    }

    /// The TV's receipt over the transcript that includes the sealed profile frame.
    package static func receipt(_ keys: PairingKeys, binding: PairingBinding, transcript: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: receiptMessage(binding, transcript), using: keys.receipt))
    }

    package static func verifyReceipt(_ mac: Data, keys: PairingKeys, binding: PairingBinding, transcript: Data) throws(PairingError) {
        guard HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: receiptMessage(binding, transcript), using: keys.receipt)
        else { throw .authenticationFailed }
    }

    private static func receiptMessage(_ binding: PairingBinding, _ transcript: Data) -> Data {
        binding.record("wgex-pair-receipt v2", [Data(PairingRole.tv.rawValue.utf8), transcript])
    }
}
