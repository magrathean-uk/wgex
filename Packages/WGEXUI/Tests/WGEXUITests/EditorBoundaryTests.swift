// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXUI

private struct EditorBoundaryTests {
    @Test
    func `new links have stable independent keys and existing servers start empty`() throws {
        let parsed = try EditorFixtures.parsed()
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        model.addPeer(); model.addPeer(); model.addPeer(intent: .existingServer)
        let peers = Array(model.draft.peers.suffix(3))
        let first = try #require(model.presharedKeyForField(peerID: peers[0].id))
        let second = try #require(model.presharedKeyForField(peerID: peers[1].id))
        #expect(first != second)
        #expect(model.presharedKeyForField(peerID: peers[2].id) == nil)
        model.movePeers(from: IndexSet(integer: model.draft.peers.count - 3), to: model.draft.peers.count)
        #expect(model.presharedKeyForField(peerID: peers[0].id) == first)
        model.rotatePresharedKey(peerID: peers[0].id)
        #expect(model.presharedKeyForField(peerID: peers[0].id) != first)
        model.useExistingServer(peerID: peers[0].id)
        #expect(model.presharedKeyForField(peerID: peers[0].id) == nil)
        #expect(model.draft.peers.first { $0.id == peers[0].id }?.linkIntent == .existingServer)
        var data = Data(second.utf8)
        let supplied = try SecretBytes(wiping: &data)
        try model.setPresharedKey(supplied, peerID: peers[2].id)
        #expect(model.presharedKeyForField(peerID: peers[2].id) == second)
    }

    @Test
    func `failed generation leaves no partial peer`() throws {
        let parsed = try EditorFixtures.parsed()
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        let before = model.draft
        #expect(throws: KeyError.randomSourceFailed) {
            try model.addPeer(intent: .newLink, generate: { throw KeyError.randomSourceFailed })
        }
        #expect(model.draft == before)
        #expect(!model.isDirty)
    }

    @Test
    func `generated keys stay with their peers through reorder and packing`() throws {
        let parsed = try EditorFixtures.parsed()
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        model.addPeer(); model.addPeer()
        let ids = model.draft.peers.suffix(2).map(\.id)
        let texts = try ids.map { try #require(model.presharedKeyForField(peerID: $0)) }
        let keys = try [77, 78].map { try PublicKey(rawValue: Data(repeating: UInt8($0), count: 32)) }
        for (id, key) in zip(ids, keys) {
            let index = try #require(model.draft.peers.firstIndex { $0.id == id })
            model.draft.peers[index].publicKey = key.base64
        }
        model.movePeers(from: IndexSet(integer: model.draft.peers.count - 2), to: model.draft.peers.count)
        let profile = model.candidateProfile
        let secrets = try model.makeSecrets()
        for (key, text) in zip(keys, texts) {
            let reference = try #require(profile.secrets.presharedKeys[key])
            let matches = try secrets.withKey(reference) { raw in Data(raw).base64EncodedString() == text }
            #expect(matches)
        }
    }

    @Test(arguments: [
        ConfigDiagnostic.Code.unknownKey, .duplicatePeer, .invalidCIDR, .invalidKey, .invalidEndpoint, .invalidPort,
        .invalidMTU, .limitExceeded, .controlCharacter, .dnsOutsideAllowedIPs, .noAddresses, .noPeers,
        .keyInUseElsewhere, .invalidDNS, .invalidKeepalive,
    ])
    func `every diagnostic reachable from a UDP editor has a live badge and summary`(_ code: ConfigDiagnostic.Code) throws {
        var parsed = try EditorFixtures.parsed()
        if code == .unknownKey {
            parsed.profile.schemaVersion = 99
        }
        let keys: Set<PublicKey> = code == .keyInUseElsewhere ? [parsed.profile.interface.publicKey] : []
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets, publicKeysInUse: keys)
        try trigger(code, model: model)
        let issues = model.diagnostics.filter { $0.diagnostic.code == code }
        #expect(!issues.isEmpty)
        #expect(issues.allSatisfy { !$0.fields.isEmpty })
        #expect(model.canSave == (code == .keyInUseElsewhere || code == .dnsOutsideAllowedIPs))
    }

    private func trigger(_ code: ConfigDiagnostic.Code, model: ProfileEditorModel) throws {
        if code == .invalidDNS {
            model.draft.dns = "not an address"
        }
        try triggerInterface(code, model: model)
        triggerPeer(code, model: model)
    }

    private func triggerInterface(_ code: ConfigDiagnostic.Code, model: ProfileEditorModel) throws {
        switch code {
        case .invalidCIDR: model.draft.addresses = "::/129"
        case .invalidKey:
            let bad = try SecretBytes(zeroedCount: 44)
            do { try model.setPrivateKey(bad) } catch { /* The field reports a safe validation error. */ }
        case .invalidPort: model.draft.listenPort = "65536"
        case .invalidMTU: model.draft.mtu = "12x"
        case .limitExceeded: model.draft.name = String(repeating: "a", count: 129)
        case .controlCharacter: model.draft.name = "bad\nname"
        case .dnsOutsideAllowedIPs: model.draft.protection.dnsPolicy = .systemDefault
        case .noAddresses: model.draft.addresses = ""
        default: break
        }
    }

    private func triggerPeer(_ code: ConfigDiagnostic.Code, model: ProfileEditorModel) {
        switch code {
        case .duplicatePeer:
            var other = PeerEditorDraft(); other.publicKey = model.draft.peers[0].publicKey
            model.draft.peers.append(other)
        case .invalidEndpoint: model.draft.peers[0].endpoint = "[bad]:123"
        case .invalidKeepalive: model.draft.peers[0].keepalive = "65536"
        case .noPeers: model.draft.peers = []
        default: break
        }
    }

    @Test(arguments: [UInt16(1280), 1500])
    func `numeric bounds are validated without clamping`(mtu: UInt16) throws {
        let parsed = try EditorFixtures.parsed()
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        model.draft.listenPort = "65535"; model.draft.mtu = String(mtu); model.draft.peers[0].keepalive = "65535"
        #expect(model.canSave)
        let profile = try model.validatedProfile()
        #expect(profile.interface.listenPort == 65535)
        #expect(profile.interface.mtu == mtu)
        #expect(profile.peers[0].persistentKeepalive == 65535)
        model.draft.peers[0].keepalive = "0"
        #expect(model.canSave)
        // 0 is no fixed port, as in a file.
        model.draft.listenPort = "0"
        #expect(try model.validatedProfile().interface.listenPort == nil)
    }

    @Test(arguments: ["+1280", "1280.0", "-1", "12 80", "0x500"])
    func `MTU text that is not a number is retained and rejected`(text: String) throws {
        let parsed = try EditorFixtures.parsed()
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        model.draft.mtu = text
        #expect(!model.canSave)
        #expect(model.diagnostics(for: .mtu).contains { $0.code == .invalidMTU && $0.severity == .error })
        #expect(model.draft.mtu == text)
    }

    @Test(arguments: [
        ("1279", "10.0.0.2/32", UInt16?.some(1279), ConfigDiagnostic.Code.unusualMTU),
        ("1279", "fd77::2/128", 1280, .adjustedMTU),
        ("575", "10.0.0.2/32", 576, .adjustedMTU),
        ("9000", "10.0.0.2/32", 1500, .adjustedMTU),
        ("65536", "10.0.0.2/32", 1500, .adjustedMTU),
        ("0", "10.0.0.2/32", nil, .adjustedMTU),
    ])
    func `an MTU the tunnel cannot use is a warning, Save stays available and the tunnel gets the nearest value`(
        text: String, address: String, saved: UInt16?, warning: ConfigDiagnostic.Code,
    ) throws {
        let parsed = try EditorFixtures.parsed()
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        model.draft.addresses = address; model.draft.mtu = text
        #expect(model.canSave)
        let notes = model.diagnostics(for: .mtu)
        #expect(notes.contains { $0.code == warning && $0.severity == .warning })
        #expect(!notes.contains { $0.severity == .error })
        #expect(try model.validatedProfile().interface.mtu == saved)
        #expect(model.draft.mtu == text)
    }

    @Test
    func `preshared key follows peer identity when its public key changes`() throws {
        let parsed = try EditorFixtures.parsed("multi-peer-split")
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        let id = try #require(model.draft.peers.first?.id)
        let oldKey = parsed.profile.peers[0].publicKey
        let reference = try #require(parsed.profile.secrets.presharedKeys[oldKey])
        var encoded = try SecretBytes(zeroedCount: 44)
        try parsed.secrets.withKey(reference) { raw in
            try encoded.withUnsafeMutableBytes { try ByteCodec.encode(raw, into: $0, encoding: .base64) }
        }
        try model.setPresharedKey(encoded, peerID: id)
        #expect(!model.isDirty)
        let replacement = try PublicKey(rawValue: Data(repeating: 99, count: 32))
        model.draft.peers[0].publicKey = replacement.base64
        let profile = try model.validatedProfile()
        #expect(profile.secrets.presharedKeys[oldKey] == nil)
        #expect(profile.secrets.presharedKeys[replacement] == reference)
        let secrets = try model.makeSecrets()
        let equal = try secrets.withKey(reference) { new in
            try parsed.secrets.withKey(reference) { old in new.elementsEqual(old) }
        }
        #expect(equal)
        model.removePresharedKey(peerID: id)
        #expect(try !model.validatedProfile().peers[0].hasPresharedKey)
    }

    @Test
    func `saving an edited draft keeps the original text for the export to edit`() throws {
        let parsed = try EditorFixtures.parsed()
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        model.draft.mtu = model.draft.mtu == "1400" ? "1401" : "1400"
        #expect(model.isDirty)
        model.markSaved()
        #expect(!model.isDirty)
        #expect(try model.validatedProfile().original == parsed.profile.original)
    }
}
