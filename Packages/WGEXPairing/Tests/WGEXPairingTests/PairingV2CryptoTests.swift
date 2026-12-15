// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import Testing
@testable import WGEXPairing

/// HKDF-SHA256 over a fixed secret, so every derived value has a golden fixture.
private struct FixedExporter: PairingExporting {
    var secret = SymmetricKey(data: Data(repeating: 0x01, count: 32))

    func exportSecret(context: some DataProtocol, outputByteCount: Int) throws -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: secret, info: Data(context), outputByteCount: outputByteCount)
    }
}

private struct ConstantExporter: PairingExporting {
    let byte: UInt8

    func exportSecret(context _: some DataProtocol, outputByteCount: Int) throws -> SymmetricKey {
        SymmetricKey(data: Data(repeating: byte, count: outputByteCount))
    }
}

private struct FailingExporter: PairingExporting {
    func exportSecret(context _: some DataProtocol, outputByteCount _: Int) throws -> SymmetricKey {
        throw CryptoKitError.incorrectParameterSize
    }
}

/// Golden values were cross-checked with an independent Python implementation of the same records and HKDF.
private struct PairingV2CryptoTests {
    private let sid = "12345678-1234-1234-1234-123456789abc"
    private let transcript = Data(repeating: 0xAB, count: 32)

    private var binding: PairingBinding {
        get throws { try PairingBinding(mode: .manual, sessionID: sid) }
    }

    private var keys: PairingKeys {
        get throws { try PairingKeys(exporter: FixedExporter(), binding: binding, transcript: transcript) }
    }

    @Test
    func `binding rejects non-canonical session IDs`() {
        #expect(throws: PairingError.invalidSessionID) { _ = try PairingBinding(mode: .qr, sessionID: sid.uppercased()) }
        #expect(throws: PairingError.invalidSessionID) { _ = try PairingBinding(mode: .qr, sessionID: "") }
    }

    @Test
    func `transcript is domain-, mode- and order-bound with golden digests`() throws {
        #expect(PairingTranscript(mode: .qr).digest == pairingHex(Golden.emptyQRTranscript))
        #expect(PairingTranscript(mode: .manual).digest != PairingTranscript(mode: .qr).digest)
        let hello = try PairingMessage(.hello, [Data([2]), Data(), Data(repeating: 0x11, count: 32)])
        let ack = try PairingMessage(.keyCommitAck, [])
        var forward = PairingTranscript(mode: .manual); try forward.append(hello); try forward.append(ack)
        var reverse = PairingTranscript(mode: .manual); try reverse.append(ack); try reverse.append(hello)
        #expect(forward.digest == pairingHex(Golden.manualHelloAckTranscript))
        #expect(forward.digest != reverse.digest)
        // The v1 transcript was a bare SHA-256 over the framed messages, with no domain or mode prefix.
        var v2 = PairingTranscript(mode: .manual); try v2.append(ack)
        #expect(try Data(SHA256.hash(data: PairingFrame.encode(Data([1, 3])))) != v2.digest)
    }

    @Test
    func `commitments and HPKE info match golden fixtures`() throws {
        let value = try binding
        let commitment = PairingCrypto.keyCommitment(
            value, transcript: transcript, tvKey: Data(repeating: 0x42, count: 1216), challenge: Data(repeating: 0x55, count: 32),
        )
        #expect(commitment == pairingHex(Golden.manualCommitment))
        let info = PairingCrypto.hpkeInfo(value, transcript: transcript)
        #expect(info.count == 161)
        #expect(Data(SHA256.hash(data: info)) == pairingHex(Golden.hpkeInfoHash))
        let nonce = Data(repeating: 0x66, count: 32)
        #expect(PairingCrypto.sasCommitment(.tv, value, transcript: transcript, nonce: nonce) == pairingHex(Golden.tvSASCommitment))
        #expect(PairingCrypto.sasCommitment(.sender, value, transcript: transcript, nonce: nonce)
            == pairingHex(Golden.senderSASCommitment))
    }

    @Test
    func `exporter material confirmations AAD and receipt match golden fixtures`() throws {
        let value = try binding
        let keys = try keys
        #expect(keys.shortAuthenticationString == Golden.sas)
        #expect(bytes(keys.senderConfirmation) == pairingHex(Golden.senderConfirmationMaterial))
        #expect(bytes(keys.tvConfirmation) == pairingHex(Golden.tvConfirmationMaterial))
        #expect(bytes(keys.receipt) == pairingHex(Golden.receiptMaterial))
        #expect(PairingCrypto.confirmation(keys, role: .sender, binding: value, transcript: transcript)
            == pairingHex(Golden.senderConfirmation))
        #expect(PairingCrypto.confirmation(keys, role: .tv, binding: value, transcript: transcript) == pairingHex(Golden.tvConfirmation))
        #expect(Data(SHA256.hash(data: PairingCrypto.profileAAD(value, transcript: transcript))) == pairingHex(Golden.profileAADHash))
        #expect(PairingCrypto.receipt(keys, binding: value, transcript: transcript) == pairingHex(Golden.receipt))
    }

    @Test
    func `every derived key is distinct`() throws {
        let keys = try keys
        let all = [keys.senderConfirmation, keys.tvConfirmation, keys.receipt].map(bytes)
        #expect(Set(all).count == 3)
    }

    @Test
    func `mode session and transcript each change every derived value`() throws {
        let base = try snapshot(binding, transcript)
        let variants = try [
            snapshot(PairingBinding(mode: .qr, sessionID: sid), transcript),
            snapshot(PairingBinding(mode: .manual, sessionID: "12345678-1234-1234-1234-123456789abd"), transcript),
            snapshot(binding, Data(repeating: 0xAC, count: 32)),
        ]
        for variant in variants {
            for (lhs, rhs) in zip(base, variant) {
                #expect(lhs != rhs)
            }
        }
    }

    @Test
    func `confirmations are role-bound and verify only for their own role and transcript`() throws {
        let value = try binding
        let keys = try keys
        let sender = PairingCrypto.confirmation(keys, role: .sender, binding: value, transcript: transcript)
        let tv = PairingCrypto.confirmation(keys, role: .tv, binding: value, transcript: transcript)
        #expect(sender != tv)
        try PairingCrypto.verifyConfirmation(sender, keys: keys, role: .sender, binding: value, transcript: transcript)
        try PairingCrypto.verifyConfirmation(tv, keys: keys, role: .tv, binding: value, transcript: transcript)
        #expect(throws: PairingError.authenticationFailed) {
            try PairingCrypto.verifyConfirmation(sender, keys: keys, role: .tv, binding: value, transcript: transcript)
        }
        #expect(throws: PairingError.authenticationFailed) {
            try PairingCrypto.verifyConfirmation(sender, keys: keys, role: .sender, binding: value, transcript: Data(count: 32))
        }
        let qr = try PairingBinding(mode: .qr, sessionID: sid)
        #expect(throws: PairingError.authenticationFailed) {
            try PairingCrypto.verifyConfirmation(sender, keys: keys, role: .sender, binding: qr, transcript: transcript)
        }
        // The v1 proof was HMAC(role + transcript) with no binding; a v2 confirmation never equals it.
        let v1 = Data(HMAC<SHA256>.authenticationCode(for: Data("sender".utf8) + transcript, using: keys.senderConfirmation))
        #expect(v1 != sender)
    }

    @Test
    func `receipt verifies only over its own transcript`() throws {
        let value = try binding
        let keys = try keys
        let receipt = PairingCrypto.receipt(keys, binding: value, transcript: transcript)
        try PairingCrypto.verifyReceipt(receipt, keys: keys, binding: value, transcript: transcript)
        #expect(throws: PairingError.authenticationFailed) {
            try PairingCrypto.verifyReceipt(receipt, keys: keys, binding: value, transcript: Data(count: 32))
        }
        let tvConfirmation = PairingCrypto.confirmation(keys, role: .tv, binding: value, transcript: transcript)
        #expect(throws: PairingError.authenticationFailed) {
            try PairingCrypto.verifyReceipt(tvConfirmation, keys: keys, binding: value, transcript: transcript)
        }
    }

    @Test(arguments: [
        ("00000000", "000000"),
        ("000f423f", "999999"),
        ("000f4240", "000000"),
        ("fff13d7f", "999999"),
        ("fff13d80" + "00000007", "000007"),
        ("ffffffff" + "000f423f", "999999"),
        ("ffffffff" + "000f42", nil),
        ("ff", nil),
        ("", nil),
    ] as [(String, String?)])
    func `SAS mapping rejects the biased tail and pads to six digits`(input: String, expected: String?) {
        #expect(PairingCrypto.sasDigits(pairingHex(input)) == expected)
    }

    @Test
    func `SAS limit is the largest multiple of a million within 32 bits`() {
        let limit = UInt64(PairingCrypto.sasCandidateLimit)
        #expect(limit % 1_000_000 == 0)
        #expect(limit + 1_000_000 > UInt64(UInt32.max) + 1)
        #expect(PairingCrypto.sasDigits(Data(repeating: 0xFF, count: PairingCrypto.sasExportLength)) == nil)
    }

    @Test
    func `exporter failure or an all-rejected SAS yields no keys`() throws {
        let value = try binding
        #expect(throws: PairingError.authenticationFailed) {
            _ = try PairingKeys(exporter: FailingExporter(), binding: value, transcript: transcript)
        }
        #expect(throws: PairingError.authenticationFailed) {
            _ = try PairingKeys(exporter: ConstantExporter(byte: 0xFF), binding: value, transcript: transcript)
        }
        #expect(try PairingKeys(exporter: ConstantExporter(byte: 0), binding: value, transcript: transcript)
            .shortAuthenticationString == "000000")
    }

    @Test
    func `live X-Wing contexts agree on SAS confirmations AAD and receipt`() throws {
        let value = try binding
        let tvKey = try XWingMLKEM768X25519.PrivateKey.generate()
        let info = PairingCrypto.hpkeInfo(value, transcript: transcript)
        var sender = try HPKE.Sender(recipientKey: tvKey.publicKey, ciphersuite: PairingProtocol.suite, info: info)
        var recipient = try HPKE.Recipient(
            privateKey: tvKey, ciphersuite: PairingProtocol.suite, info: info, encapsulatedKey: sender.encapsulatedKey,
        )
        let senderKeys = try PairingKeys(exporter: sender, binding: value, transcript: transcript)
        let tvKeys = try PairingKeys(exporter: recipient, binding: value, transcript: transcript)
        #expect(senderKeys.shortAuthenticationString == tvKeys.shortAuthenticationString)
        #expect(senderKeys.shortAuthenticationString.utf8.count == 6)

        let tvConfirm = PairingCrypto.confirmation(tvKeys, role: .tv, binding: value, transcript: transcript)
        try PairingCrypto.verifyConfirmation(tvConfirm, keys: senderKeys, role: .tv, binding: value, transcript: transcript)
        let senderConfirm = PairingCrypto.confirmation(senderKeys, role: .sender, binding: value, transcript: transcript)
        try PairingCrypto.verifyConfirmation(senderConfirm, keys: tvKeys, role: .sender, binding: value, transcript: transcript)

        let sealedTranscript = Data(repeating: 0xCD, count: 32)
        let aad = PairingCrypto.profileAAD(value, transcript: sealedTranscript)
        let ciphertext = try sender.seal(Data("[Interface]\n".utf8), authenticating: aad)
        var wrong = recipient
        #expect(throws: (any Error).self) {
            _ = try wrong.open(ciphertext, authenticating: PairingCrypto.profileAAD(value, transcript: transcript))
        }
        #expect(try recipient.open(ciphertext, authenticating: aad) == Data("[Interface]\n".utf8))

        let receipt = PairingCrypto.receipt(tvKeys, binding: value, transcript: sealedTranscript)
        try PairingCrypto.verifyReceipt(receipt, keys: senderKeys, binding: value, transcript: sealedTranscript)
    }

    @Test
    func `a context with different HPKE info derives a different SAS`() throws {
        let value = try binding
        let tvKey = try XWingMLKEM768X25519.PrivateKey.generate()
        let sender = try HPKE.Sender(
            recipientKey: tvKey.publicKey, ciphersuite: PairingProtocol.suite, info: PairingCrypto.hpkeInfo(value, transcript: transcript),
        )
        let recipient = try HPKE.Recipient(
            privateKey: tvKey, ciphersuite: PairingProtocol.suite,
            info: PairingCrypto.hpkeInfo(PairingBinding(mode: .qr, sessionID: sid), transcript: transcript),
            encapsulatedKey: sender.encapsulatedKey,
        )
        let senderKeys = try PairingKeys(exporter: sender, binding: value, transcript: transcript)
        let tvKeys = try PairingKeys(exporter: recipient, binding: value, transcript: transcript)
        #expect(bytes(senderKeys.tvConfirmation) != bytes(tvKeys.tvConfirmation))
    }

    private func snapshot(_ binding: PairingBinding, _ transcript: Data) throws -> [Data] {
        let keys = try PairingKeys(exporter: FixedExporter(), binding: binding, transcript: transcript)
        return [
            Data(keys.shortAuthenticationString.utf8),
            bytes(keys.senderConfirmation), bytes(keys.tvConfirmation), bytes(keys.receipt),
            PairingCrypto.confirmation(keys, role: .sender, binding: binding, transcript: transcript),
            PairingCrypto.confirmation(keys, role: .tv, binding: binding, transcript: transcript),
            PairingCrypto.profileAAD(binding, transcript: transcript),
            PairingCrypto.receipt(keys, binding: binding, transcript: transcript),
            PairingCrypto.hpkeInfo(binding, transcript: transcript),
            PairingCrypto.sasCommitment(.tv, binding, transcript: transcript, nonce: Data(count: 32)),
            PairingCrypto.keyCommitment(binding, transcript: transcript, tvKey: Data(count: 1216), challenge: Data(count: 32)),
        ]
    }

    private func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }
}

private enum Golden {
    static let emptyQRTranscript = "fe3bd4f8a84bac70bd14a44e4266aa56 b39175550e883a1fb8ef4a6ff861711a"
    static let manualHelloAckTranscript = "e95c7b2cab351afcf72f342051e44973 10f23a998e161f106d71860cdbd1f763"
    static let manualCommitment = "96218e353a37654d3fcf3faab6decdc3 b0f2969d463fc3c96caea4e553f0ac52"
    static let hpkeInfoHash = "19f82f0f30d780d7aa497fb1dec72dd8 9b354fc99eeb174462df20cca3c8e32c"
    static let tvSASCommitment = "2c11126c73a932655db6b2074b6273e3 18537b2e4eff89bf4a46d06e7be6bd80"
    static let senderSASCommitment = "b40f9b298426c2ec768eff8f4ad4573a 969f375a48f21290eebc0a3a182954d5"
    static let sas = "407865"
    static let senderConfirmationMaterial = "14f16b01d166cd1addf313e8a927b39b d51b1b26719305f1c3ca1601a009e0bd"
    static let tvConfirmationMaterial = "fe9177b555fafaa85768d1077e69ed19 e9c1067d8ba34bd7f4ebd3d958944bb0"
    static let receiptMaterial = "271de5134477423d6aabf8fbe0ab0e62 16689d0fc02eee3c337de2e1175d524f"
    static let senderConfirmation = "9182aab96ed7a88abb993072f398fdbf a5ebe12407bffa6e74b12d6e178b9529"
    static let tvConfirmation = "dc53afdcd6e39dfe90fc480b21f927f3 dd36ae6679a8dbf6414a1dfdee167dc3"
    static let profileAADHash = "9434c2002aec0f6373a1d137455e970a 197199d6412a05f8e678ed503802f79c"
    static let receipt = "349e9f241f5f5272f93d67655003c117 9abcb689d6fa6ebf70993c31f4bd2dee"
}
