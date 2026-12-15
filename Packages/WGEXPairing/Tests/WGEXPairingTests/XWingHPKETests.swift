// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import Testing

/// Platform contract for the pairing v2 suite: the properties WGEX relies on from
/// CryptoKit's X-Wing (ML-KEM-768 + X25519) HPKE before any wire fixture is frozen.
private struct XWingHPKETests {
    private let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
    private let info = Data("wgex xwing contract".utf8)
    private let aad = Data("wgex xwing aad".utf8)

    @Test
    func `suite is X-Wing with SHA-256 and AES-256-GCM`() {
        #expect(suite.kem == .XWingMLKEM768X25519)
        #expect(suite.kdf == .HKDF_SHA256)
        #expect(suite.aead == .AES_GCM_256)
    }

    @Test
    func `public key and encapsulation sizes match the X-Wing draft`() throws {
        let key = try XWingMLKEM768X25519.PrivateKey.generate()
        #expect(key.publicKey.rawRepresentation.count == 1216)
        #expect(try key.publicKey.hpkeRepresentation(kem: .XWingMLKEM768X25519).count == 1216)
        #expect(key.seedRepresentation.count == 32)
        let sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: info)
        #expect(sender.encapsulatedKey.count == 1120)
    }

    @Test
    func `HPKE representation is the raw key and round trips byte for byte`() throws {
        let key = try XWingMLKEM768X25519.PrivateKey.generate().publicKey
        let encoded = try key.hpkeRepresentation(kem: .XWingMLKEM768X25519)
        #expect(encoded == key.rawRepresentation)
        let decoded = try XWingMLKEM768X25519.PublicKey(encoded, kem: .XWingMLKEM768X25519)
        #expect(try decoded.hpkeRepresentation(kem: .XWingMLKEM768X25519) == encoded)
        #expect(try XWingMLKEM768X25519.PublicKey(rawRepresentation: encoded).rawRepresentation == encoded)
    }

    @Test(arguments: [0, 32, 1184, 1215, 1217, 2432])
    func `public key import rejects every wrong length`(length: Int) {
        #expect(throws: (any Error).self) {
            _ = try XWingMLKEM768X25519.PublicKey(Data(repeating: 1, count: length), kem: .XWingMLKEM768X25519)
        }
    }

    @Test
    func `public key import rejects another suite's KEM`() throws {
        let encoded = try XWingMLKEM768X25519.PrivateKey.generate().publicKey.rawRepresentation
        #expect(throws: (any Error).self) { _ = try XWingMLKEM768X25519.PublicKey(encoded, kem: .Curve25519_HKDF_SHA256) }
    }

    /// FIPS 203 modulus check: a 12-bit ML-KEM coefficient at or above q = 3329 is not a canonical encapsulation key.
    /// CryptoKit 27.2 imports such a key unchanged and rejects it only at encapsulation, so WGEX validates first.
    @Test
    func `out-of-range ML-KEM coefficient imports but cannot encapsulate`() throws {
        var encoded = try XWingMLKEM768X25519.PrivateKey.generate().publicKey.rawRepresentation
        encoded[encoded.startIndex] = 0xFF
        encoded[encoded.startIndex + 1] |= 0x0F
        let key = try XWingMLKEM768X25519.PublicKey(encoded, kem: .XWingMLKEM768X25519)
        #expect(try key.hpkeRepresentation(kem: .XWingMLKEM768X25519) == encoded)
        #expect(throws: (any Error).self) { _ = try key.encapsulate() }
        #expect(throws: (any Error).self) { _ = try HPKE.Sender(recipientKey: key, ciphersuite: suite, info: info) }
    }

    @Test
    func `all-zero X25519 half imports but cannot encapsulate`() throws {
        var encoded = try XWingMLKEM768X25519.PrivateKey.generate().publicKey.rawRepresentation
        encoded.replaceSubrange(encoded.index(encoded.startIndex, offsetBy: 1184) ..< encoded.endIndex, with: Data(count: 32))
        let key = try XWingMLKEM768X25519.PublicKey(encoded, kem: .XWingMLKEM768X25519)
        #expect(throws: (any Error).self) { _ = try HPKE.Sender(recipientKey: key, ciphersuite: suite, info: info) }
    }

    @Test
    func `a fixed seed regenerates the same key pair`() throws {
        let seed = Data(repeating: 0x42, count: 32)
        let first = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
        let second = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
        #expect(first.publicKey.rawRepresentation == second.publicKey.rawRepresentation)
        let other = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(repeating: 0x43, count: 32), publicKey: nil)
        #expect(other.publicKey.rawRepresentation != first.publicKey.rawRepresentation)
    }

    @Test
    func `encapsulation is fresh for every sender context`() throws {
        let key = try XWingMLKEM768X25519.PrivateKey.generate()
        let first = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: info)
        let second = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: info)
        #expect(first.encapsulatedKey != second.encapsulatedKey)
    }

    @Test
    func `seal and open agree in order with AAD and a 16-byte tag`() throws {
        let (_, sender, recipient) = try pair()
        var seal = sender; var open = recipient
        let messages = [Data("first".utf8), Data(), Data(repeating: 7, count: 300)]
        for message in messages {
            let ciphertext = try seal.seal(message, authenticating: aad)
            #expect(ciphertext.count == message.count + 16)
            #expect(try open.open(ciphertext, authenticating: aad) == message)
        }
    }

    @Test
    func `largest pairing profile seals within the frame ceiling`() throws {
        let (_, sender, recipient) = try pair()
        var seal = sender; var open = recipient
        let plaintext = Data(repeating: 0x61, count: 64 * 1024 - 6 - 16)
        let ciphertext = try seal.seal(plaintext, authenticating: aad)
        #expect(ciphertext.count == 64 * 1024 - 6)
        #expect(try open.open(ciphertext, authenticating: aad) == plaintext)
    }

    @Test
    func `exporter agrees across roles and separates contexts and lengths`() throws {
        let (_, sender, recipient) = try pair()
        let context = Data("wgex exporter".utf8)
        let senderSecret = try bytes(sender.exportSecret(context: context, outputByteCount: 32))
        #expect(try senderSecret == bytes(recipient.exportSecret(context: context, outputByteCount: 32)))
        #expect(try senderSecret != bytes(sender.exportSecret(context: Data("wgex other".utf8), outputByteCount: 32)))
        let short = try bytes(sender.exportSecret(context: context, outputByteCount: 8))
        #expect(short.count == 8)
        #expect(short != senderSecret.prefix(8))
    }

    @Test
    func `exporter is stable after sealing`() throws {
        let (_, sender, _) = try pair()
        var context = sender
        let before = try bytes(context.exportSecret(context: Data("x".utf8), outputByteCount: 32))
        _ = try context.seal(Data("message".utf8), authenticating: aad)
        #expect(try bytes(context.exportSecret(context: Data("x".utf8), outputByteCount: 32)) == before)
    }

    @Test
    func `open fails on tampered ciphertext AAD or order`() throws {
        let (_, sender, recipient) = try pair()
        var seal = sender
        let first = try seal.seal(Data("one".utf8), authenticating: aad)
        let second = try seal.seal(Data("two".utf8), authenticating: aad)
        var tampered = first; tampered[tampered.startIndex] ^= 1
        var open = recipient
        #expect(throws: (any Error).self) { _ = try open.open(tampered, authenticating: aad) }
        open = recipient
        #expect(throws: (any Error).self) { _ = try open.open(first, authenticating: Data("other".utf8)) }
        open = recipient
        #expect(throws: (any Error).self) { _ = try open.open(second, authenticating: aad) }
    }

    @Test
    func `different info or a tampered encapsulation yields no shared context`() throws {
        let key = try XWingMLKEM768X25519.PrivateKey.generate()
        var sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: info)
        let ciphertext = try sender.seal(Data("payload".utf8), authenticating: aad)
        let context = Data("x".utf8)
        let expected = try bytes(sender.exportSecret(context: context, outputByteCount: 32))

        var wrongInfo = try HPKE.Recipient(
            privateKey: key, ciphersuite: suite, info: Data("other info".utf8), encapsulatedKey: sender.encapsulatedKey,
        )
        #expect(throws: (any Error).self) { _ = try wrongInfo.open(ciphertext, authenticating: aad) }
        #expect(try bytes(wrongInfo.exportSecret(context: context, outputByteCount: 32)) != expected)

        // ML-KEM rejects implicitly: a modified encapsulation decapsulates to an unrelated secret, so it fails at open.
        var encapsulation = sender.encapsulatedKey; encapsulation[encapsulation.startIndex + 10] ^= 0x01
        let tampered = try? HPKE.Recipient(privateKey: key, ciphersuite: suite, info: info, encapsulatedKey: encapsulation)
        if var tampered {
            #expect(throws: (any Error).self) { _ = try tampered.open(ciphertext, authenticating: aad) }
            #expect(try bytes(tampered.exportSecret(context: context, outputByteCount: 32)) != expected)
        }
        for length in [0, 1119, 1121] {
            #expect(throws: (any Error).self) {
                _ = try HPKE.Recipient(
                    privateKey: key, ciphersuite: suite, info: info, encapsulatedKey: Data(repeating: 3, count: length),
                )
            }
        }
    }

    @Test
    func `a different recipient key cannot open the context`() throws {
        let (_, sender, _) = try pair()
        var seal = sender
        let ciphertext = try seal.seal(Data("payload".utf8), authenticating: aad)
        let stranger = try XWingMLKEM768X25519.PrivateKey.generate()
        var open = try HPKE.Recipient(privateKey: stranger, ciphersuite: suite, info: info, encapsulatedKey: sender.encapsulatedKey)
        #expect(throws: (any Error).self) { _ = try open.open(ciphertext, authenticating: aad) }
    }

    @Test
    func `KEM encapsulate and decapsulate agree outside HPKE`() throws {
        let key = try XWingMLKEM768X25519.PrivateKey.generate()
        let result = try key.publicKey.encapsulate()
        #expect(result.encapsulated.count == 1120)
        #expect(try bytes(key.decapsulate(result.encapsulated)) == bytes(result.sharedSecret))
        #expect(bytes(result.sharedSecret).count == 32)
    }

    /// draft-connolly-cfrg-xwing-kem-11 appendix C, first vector: CryptoKit expands the same seed to the
    /// published key and decapsulates the published ciphertext to the published secret.
    @Test
    func `X-Wing draft vector expands the seed and decapsulates the ciphertext`() throws {
        let key = try XWingMLKEM768X25519.PrivateKey(
            seedRepresentation: hex("7f9c2ba4e88f827d616045507605853e d73b8093f6efbc88eb1a6eacfa66ef26"), publicKey: nil,
        )
        #expect(Data(SHA256.hash(data: key.publicKey.rawRepresentation)) ==
            hex("2e816deebcd76c5c80d0cd2d17447887 1658e8e2ff42bc9d4a6e486372e856bb"))
        let secret = try key.decapsulate(hex(XWingDraftVectors.draftCiphertext))
        #expect(bytes(secret) == hex("d2df0522128f09dd8e2c92b1e905c793 d8f57a54c3da25861f10bf4ca613e384"))
    }

    /// draft-ietf-hpke-pq-05 appendix A.5 (X-Wing, HKDF-SHA256, ChaCha20-Poly1305), recipient side. The AEAD differs
    /// from the pairing suite, but the vector proves CryptoKit's X-Wing KEM ID, labels and key schedule match the draft.
    @Test
    func `HPKE-PQ draft vector opens and exports on the recipient side`() throws {
        let key = try XWingMLKEM768X25519.PrivateKey(
            seedRepresentation: hex("b6bfa0299b955e85224df2e468f29eea b377ff3b96d4462b39447a22d32b91be"), publicKey: nil,
        )
        #expect(Data(SHA256.hash(data: key.publicKey.rawRepresentation)) ==
            hex("ad42b3d8669605eb351273b945e2f4bf e62986517b411e606c225d96d4de9099"))
        let draftSuite = HPKE.Ciphersuite(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA256, aead: .chaChaPoly)
        var recipient = try HPKE.Recipient(
            privateKey: key, ciphersuite: draftSuite, info: hex(XWingDraftVectors.draftInfo),
            encapsulatedKey: hex(XWingDraftVectors.draftEncapsulation),
        )
        #expect(try recipient
            .open(hex(XWingDraftVectors.draftCiphertext0), authenticating: hex("436f756e742d30")) == hex(XWingDraftVectors.draftPlaintext))
        #expect(try recipient
            .open(hex(XWingDraftVectors.draftCiphertext1), authenticating: hex("436f756e742d31")) == hex(XWingDraftVectors.draftPlaintext))
        #expect(try bytes(recipient.exportSecret(context: hex("70736575646f72616e646f6d30"), outputByteCount: 32))
            == hex("14b64c194571a8e6fc16cb4d22754c79 391081174b6001cd8050142f928defbb"))
        #expect(try bytes(recipient.exportSecret(context: hex("70736575646f72616e646f6d31"), outputByteCount: 32))
            == hex("7152f82449d4cd8137afb9b514fab679 1e0938ba7734cb62228b8385003f32a6"))
    }

    private func pair() throws -> (XWingMLKEM768X25519.PrivateKey, HPKE.Sender, HPKE.Recipient) {
        let key = try XWingMLKEM768X25519.PrivateKey.generate()
        let sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: info)
        let recipient = try HPKE.Recipient(privateKey: key, ciphersuite: suite, info: info, encapsulatedKey: sender.encapsulatedKey)
        return (key, sender, recipient)
    }

    private func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    private func hex(_ text: String) -> Data {
        let digits = Array(text.filter(\.isHexDigit).utf8)
        return Data(stride(from: 0, to: digits.count, by: 2).map {
            UInt8(String(decoding: digits[$0 ..< $0 + 2], as: UTF8.self), radix: 16) ?? 0
        })
    }
}

/// Public test vectors from the IETF drafts named on each test.
private enum XWingDraftVectors {
    static let draftCiphertext = """
    b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a273f8f96e7826cd5375a283d7da88530
    4c5de0516a0f0654243dc5b97f8bfeb831f68251219aabdd723bc6512041acbaef8af44265524942b902e68ffd23221c
    da70b1b55d776a92d1143ea3a0c475f63ee6890157c7116dae3f62bf72f60acd2bb8cc31ce2ba0de364f52b8ed38c79d
    719715963a5dd3842d8e8b43ab704e4759b5327bf027c63c8fa857c4908d5a8a7b88ac7f2be394d93c3706ddd4e698cc
    6ce370101f4d0213254238b4a2e8821b6e414a1cf20f6c1244b699046f5a01caa0a1a55516300b40d2048c77cc73afba
    79afeea9d2c0118bdf2adb8870dc328c5516cc45b1a2058141039e2c90a110a9e16b318dfb53bd49a126d6b73f215787
    517b8917cc01cabd107d06859854ee8b4f9861c226d3764c87339ab16c3667d2f49384e55456dd40414b70a6af841585
    f4c90c68725d57704ee8ee7ce6e2f9be582dbee985e038ffc346ebfb4e22158b6c84374a9ab4a44e1f91de5aac5197f8
    9bc5e5442f51f9a5937b102ba3beaebf6e1c58380a4a5fedce4a4e5026f88f528f59ffd2db41752b3a3d90efabe46389
    9b7d40870c530c8841e8712b733668ed033adbfafb2d49d37a44d4064e5863eb0af0a08d47b3cc888373bc05f7a33b84
    1bc2587c57eb69554e8a3767b7506917b6b70498727f16eac1a36ec8d8cfaf751549f2277db277e8a55a9a5106b23a02
    06b4721fa9b3048552c5bd5b594d6e247f38c18c591aea7f56249c72ce7b117afcc3a8621582f9cf71787e183dee0936
    7976e98409ad9217a497df888042384d7707a6b78f5f7fb8409e3b535175373461b776002d799cbad62860be70573ecb
    e13b246e0da7e93a52168e0fb6a9756b895ef7f0147a0dc81bfa644b088a9228160c0f9acf1379a2941cd28c06ebc80e
    44e17aa2f8177010afd78a97ce0868d1629ebb294c5151812c583daeb88685220f4da9118112e07041fcc24d5564a99f
    dbde28869fe0722387d7a9a4d16e1cc8555917e09944aa5ebaaaec2cf62693afad42a3f518fce67d273cc6c9fb5472b3
    80e8573ec7de06a3ba2fd5f931d725b493026cb0acbd3fe62d00e4c790d965d7a03a3c0b4222ba8c2a9a16e2ac658f57
    2ae0e746eafc4feba023576f08942278a041fb82a70a595d5bacbf297ce2029898a71e5c3b0d1c6228b485b1ade509b3
    5fbca7eca97b2132e7cb6bc465375146b7dceac969308ac0c2ac89e7863eb8943015b24314cafb9c7c0e85fe543d5665
    8c213632599efabfc1ec49dd8c88547bb2cc40c9d38cbd3099b4547840560531d0188cd1e9c23a0ebee0a03d5577d66b
    1d2bcb4baaf21cc7fef1e03806ca96299df0dfbc56e1b2b43e4fc20c37f834c4af62127e7dae86c3c25a2f696ac8b589
    dec71d595bfbe94b5ed4bc07d800b330796fda89edb77be0294136139354eb8cd37591578f9c600dd9be8ec6219fdd50
    7adf3397ed4d68707b8d13b24ce4cd8fb22851bfe9d632407f31ed6f7cb1600de56f17576740ce2a32fc5145030145cf
    b97e63e0e41d354274a079d3e6fb2e15
    """
    static let draftInfo = "34663634363532303666366532303631323034373732363536333639363136653230353537323665"
    static let draftPlaintext = """
    343236353631373537343739323036393733323037343732373537343638326332303734373237353734363832303632
    36353631373537343739
    """
    static let draftCiphertext0 = """
    a4ab74475a498ed725f685421f67c09a4783fe76f67bd251e1e73db8eb1452dfad4df3c6453f7edecc7bb055dde561e2
    efd54d73a3d4f1f2f02eac90ba1e9b84ded66d43aee6393524db
    """
    static let draftCiphertext1 = """
    9a38169c711afe09f0e470779b137ab236a2559faf61d55e417eaf06d48fe62364643e95ca68382a281c04c67bd88f31
    1939955a14f5f8c64344e4c103e1d94f3084f122671fc7c0cd7e
    """
    static let draftEncapsulation = """
    ab354dd589f74ee0eab7718a630cbec5df1d09058e177cd6dd141d883450ddd70c050d88bed3d07cce23415cab411108
    cc30906482a71adcb134a56e978a6152a8e063b24acd1534f264f10458152a9ed4f1f32b3d480c4f2453b7fdea772014
    6b3ee92cf8a13a4840076f68c911c65fa3db5053fb0aabf79e64cd5e7aa71b2b9641e713ec7df552e17d5020f8721ee4
    49b42c888e2a3f87cfd96e3a98c3e7c4cd8f647f899570f596bf17d2b6fa2cad19706d9cc3cf09493e1c7ffa0eb2a455
    9ae1d940fdbef97bed383e6ccfdb448d9f1a81805166b32c2af2e16878c6dc46ab43323ed9c136b925239782e3c329c3
    1a5cf2a80faf025a80766e244605c27afe4b624d9d8ca99b6ef5439ed1ad044b518c434385acd49f1369ded6624a2832
    a571ccdd70d08b3c04cb1cd3136166f9a485f536f69ec66f0293e840025ccaac42f8e5f7c9cb818076c272797047f5e5
    0c1e9f1dab81cfb48fe4c4998b2427f009702b145f34ad8dbc3e7ad4e4023057ba31cd02c4c0545ebf71eb02533e8eaa
    2b2f2690ee1407bf1f66dc5f4d836c45b82f10b720df72d237488a9af1b6dfb4741fd613379c2e211e77f7fae6b3734a
    d81de2d452005334857c4a3cbc82afc7428fe510495969b296d24e1a7431f557d48578cf92ae86c0392f0ba73755a9e5
    465c8e3495e4cd2a82d463244341e39414e26c9b242f31d2cf0e46b2aeb11dd5e56ec44834350d151344229e410faff2
    b2ace5c9b3fa12571db1d28da2c7133492781dac41b7a7e2bac2260fd12f56939033587824c9dfb17d41b3bceea53763
    193abe0c7c184d5de161ef5312f31fab42478c9a193b868e4d29b2b7624f3ebe740f393d03d843cd5327286a579fd2a6
    e37aca5b64f9316115d612c7781e704ea7d182701c5019975cad14fbf4ab3904d4a35acaf0be32d716a1ef5d7188fc41
    8ae9e60744325a3e8001655b756df94c24031c3ce32bd90c0ecdac52ca140fdad7f44d04bd0a7e2a726c54cf9793f878
    4a23296f65da3fd1cbc18300d503c5b27be99b9b0e32d20b3614dc8a999f30c2779dd7886cfd486dc1c93ebcf517b521
    0a4359d9fa1805381f0f2261ff47de01de555d98bc1a30dda557a83007b61636abaf9041f96890f0f565eefc45859fbc
    d32d91b203215541227a4fcc3d95be2ddb0702878caa20f2da62c4ff9fe33af591ba1ec241fbe2208e0480f8b1cca167
    9c096f8f5a02a33e9df445b3274ac112b43d51510135cd3f532a3379e90bb7f0cb43717e90555bb1a80924cc69577455
    687cceb9b1610c05839541e87ad83d79ef3ff24ace1934cfbe989691959d93ac48c716b672b370dd4c144ca1e3250870
    7a6ef8aa29b55759b3d054c56bee1baa6f41b84b9fc3fd681a1a1528eac578141529836a29dda1501a49ba2455367256
    d2fe6f74ebb74ef9a49a94a4c6cd1dd09810f0e9bffa69dd8c94d226d0b2977b11a35382888961004a44c60fd602e9ff
    4271287e9240ba96146515b9db9da60375aeeafeac1eeb764faebacd197df27817c35fe4c5c802e43349d7bc95c8b40c
    001449d3251c1d92ff6d5c3b08c4b27c
    """
}
