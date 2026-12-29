// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXUI

private struct EditorModelTests {
    private func editor() throws -> ProfileEditorModel {
        let parsed = try EditorFixtures.parsed()
        return try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
    }

    @Test
    func `Save requires a key addresses peers and zero errors`() throws {
        let empty = ProfileEditorModel()
        #expect(!empty.canSave)
        #expect(Set(empty.diagnostics.map(\.diagnostic.code)).isSuperset(of: [.invalidKey, .noAddresses, .noPeers, .limitExceeded]))
        let model = try editor()
        #expect(model.canSave)
        model.draft.protection.dnsPolicy = .systemDefault
        #expect(model.canSave)
        #expect(model.diagnostics.contains { $0.diagnostic.severity == .warning })
        model.draft.mtu = "9001x"
        #expect(!model.canSave)
        #expect(throws: (any Error).self) { _ = try model.validatedProfile() }
    }

    @Test
    func `Save is blocked when the edited tunnel would export over the line limit`() throws {
        func key(_ number: Int) -> String {
            Data([UInt8(number & 255), UInt8(number >> 8)] + [UInt8](repeating: 1, count: 30)).base64EncodedString()
        }
        // Three interface lines and 1,024 servers, 1,021 of them with an endpoint: 4,096 lines.
        let peers = (0 ..< 1024).map { number in
            "[Peer]\nPublicKey = \(key(number))\nAllowedIPs = 10.\(number / 256).\(number % 256).0/32"
                + (number < 1021 ? "\nEndpoint = 192.0.2.1:51820" : "")
        }
        var text = Array("[Interface]\nPrivateKey = \(key(2000))\nAddress = 10.200.0.2/32\n\(peers.joined(separator: "\n"))".utf8)
        let parsed = try parseWgQuick(&text)
        let model = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
        #expect(model.canSave)
        model.draft.mtu = "1400"
        #expect(!model.canSave)
        #expect(model.diagnostics.contains { $0.diagnostic.message == UserStrings.exportLineLimit })
        model.draft.mtu = ""
        #expect(model.canSave)
    }

    @Test
    func `an invalid domain marks only the field that holds it`() throws {
        let model = try editor()
        model.draft.dns = "192.0.2.53"
        func marked() -> [Bool] {
            [EditorField.searchDomains, .dnsPolicy, .dns].map { field in
                model.diagnostics(for: field).contains { $0.code == .invalidDNS }
            }
        }
        model.draft.searchDomains = "bad domain"
        #expect(marked() == [true, false, false])
        #expect(!model.canSave)
        model.draft.protection.dnsPolicy = .split(["also bad"])
        #expect(marked() == [true, true, false])
        #expect(model.diagnostics.filter { $0.diagnostic.code == .invalidDNS }.count == 1)
        model.draft.searchDomains = "corp.example"
        #expect(marked() == [false, true, false])
        model.draft.protection.dnsPolicy = .split(["corp.example"])
        #expect(marked() == [false, false, false])
        #expect(model.canSave)
        model.draft.dns = "not an address"
        #expect(marked() == [false, false, true])
    }

    @Test
    func `every diagnostic code has an explicit badge mapping`() {
        let mappings: [(ConfigDiagnostic.Code, Set<EditorField>)] = [
            (ConfigDiagnostic.Code.unknownKey, Set<EditorField>([.summary])),
            (.ignoredHook, [.summary]), (.amneziaField, [.summary]), (.duplicateKey, [.summary]),
            (.unsupportedSetting, [.summary]), (.invalidDNS, [.dns, .dnsPolicy]), (.invalidKeepalive, [.peers]),
            (.duplicatePeer, [.peers]), (.invalidCIDR, [.addresses]), (.invalidKey, [.privateKey]),
            (.invalidEndpoint, [.peers, .transport]), (.invalidPort, [.listenPort]), (.invalidMTU, [.mtu]),
            (.limitExceeded, [.name, .addresses, .dns, .peers]), (.controlCharacter, [.name, .searchDomains, .dnsPolicy]),
            (.dnsOutsideAllowedIPs, [.dns, .dnsPolicy]), (.noAddresses, [.addresses]), (.noPeers, [.peers]),
            (.ipv6PolicyRequired, [.ipv6Policy]), (.keyInUseElsewhere, [.privateKey]), (.carrierRequiresSinglePeer, [.peers]),
            (.keepaliveClampedByCarrier, [.peers, .transport]), (.exclusionPortEphemeral, [.exclusions]),
            (.missingDNS, [.dns]), (.noAllowedIPs, [.peers]), (.unusualMTU, [.mtu]), (.adjustedMTU, [.mtu]),
            (.ipv6BlockedIPv4Only, [.ipv6Policy]), (.unreadableComment, [.summary]), (.notUTF8Text, [.summary]),
            (.exclusionsInComment, [.exclusions]),
        ]
        #expect(Set(mappings.map(\.0)) == Set(ConfigDiagnostic.Code.allCases))
        for (code, fields) in mappings {
            #expect(ProfileEditorModel.defaultFields(for: code) == fields)
        }
    }

    @Test
    func `field initialisers retain invalid input and target the correct badges`() throws {
        let model = try editor()
        let id = try #require(model.draft.peers.first?.id)
        model.draft.addresses = "10.0.0.1/33"
        model.draft.dns = "resolver.example"
        model.draft.listenPort = "+1"
        model.draft.mtu = "-1"
        model.draft.peers[0].publicKey = "bad"
        model.draft.peers[0].endpoint = "[bad]:99"
        model.draft.peers[0].allowedIPs.add("::/129")
        model.draft.peers[0].keepalive = "65536"
        for field in [EditorField.addresses, .dns, .listenPort, .mtu, .publicKey(id), .endpoint(id), .allowedIPs(id), .keepalive(id)] {
            #expect(!model.diagnostics(for: field).isEmpty)
        }
        #expect(model.draft.addresses == "10.0.0.1/33")
        #expect(!model.canSave)
    }

    @Test
    func `core cross field rules reach the live summary`() throws {
        let model = try editor()
        model.draft.name = "\n"
        model.draft.searchDomains = "\n"
        model.draft.protection.dnsPolicy = .split([])
        model.draft.addresses = "10.0.0.2/32"
        model.draft.peers[0].allowedIPs.setAllTraffic()
        model.draft.peers[0].allowedIPs.entries.removeLast() // IPv4 only: ::/0 would carry IPv6 into the tunnel
        model.draft.protection.ipv6Policy = .tunnel
        model.draft.peers.append(model.draft.peers[0])
        let codes = Set(model.diagnostics.map(\.diagnostic.code))
        #expect(codes.isSuperset(of: [.controlCharacter, .invalidDNS, .ipv6BlockedIPv4Only, .duplicatePeer]))
        var profile = try EditorFixtures.parsed().profile
        profile.schemaVersion = 99
        let unsupported = ProfileEditorModel(profile: profile)
        #expect(unsupported.diagnostics.contains { $0.diagnostic.code == .unknownKey })
    }

    @Test
    func `dirty tracking reverses ordinary edits and confirms discard`() throws {
        let model = try editor()
        #expect(!model.isDirty)
        #expect(model.requestDiscard())
        let original = model.draft
        model.draft.name = "Changed"
        #expect(model.isDirty)
        #expect(!model.requestDiscard())
        #expect(model.showsDiscardConfirmation)
        model.draft = original
        #expect(!model.isDirty)
        model.generateKeypair()
        #expect(model.isDirty)
        model.markSaved()
        #expect(!model.isDirty)
    }

    @Test
    func `generated keypair derives the displayed public key`() throws {
        let model = try editor()
        model.generateKeypair()
        let secrets = try model.makeSecrets()
        let profile = try model.validatedProfile()
        let derived = try secrets.withKey(profile.secrets.privateKey) { raw in
            try PrivateKey(bytes: SecretBytes(copying: raw)).publicKey()
        }
        #expect(derived == model.publicKey)
    }

    @Test
    func `text that is not a key changes nothing, and a key with spaces around it is taken`() throws {
        let model = try editor()
        let id = try #require(model.draft.peers.first?.id)
        let original = model.privateKeyForField()
        let presharedKey = model.presharedKeyForField(peerID: id)
        #expect(!ProfileEditorModel.commitKeyText("not a key", using: { try model.setPrivateKey($0) }))
        #expect(!ProfileEditorModel.commitKeyText("not a key", using: { try model.setPresharedKey($0, peerID: id) }))
        #expect(model.canSave && model.canEditAsText && !model.isDirty)
        #expect(model.privateKeyForField() == original && model.presharedKeyForField(peerID: id) == presharedKey)
        let other = ProfileEditorModel()
        other.generateKeypair()
        let replacement = try #require(other.privateKeyForField())
        #expect(ProfileEditorModel.commitKeyText(" \(replacement) \n", using: { try model.setPrivateKey($0) }))
        #expect(model.privateKeyForField() == replacement && model.canSave)
    }

    @Test
    func `peers reorder with stable identity and helpers edit the exported routes`() throws {
        let model = try editor()
        let id = try #require(model.draft.peers.first?.id)
        model.addPeer()
        let second = try #require(model.draft.peers.last?.id)
        model.movePeers(from: IndexSet(integer: 0), to: 2)
        #expect(model.draft.peers.map(\.id) == [second, id])
        model.allTraffic(peerID: id)
        #expect(model.draft.peers[1].allowedIPs.routesAllTraffic)
        model.excludePrivateNetworks(peerID: id)
        #expect(model.draft.peers[1].allowedIPs.privateNetworkExclusion(dnsServers: ["10.77.0.1", "fd77:77::1"]) == .on)
        #expect(model.draft.peers[1].allowedIPs.texts.contains("::/0"))
        model.removePeer(id: second)
        #expect(model.canSave)
        let profile = try model.validatedProfile()
        #expect(profile.peers[0].allowedIPs.count > 2)
    }

    @Test
    func `descriptions and reflection never expose key bytes`() throws {
        let model = try editor()
        let printable = [
            model.description,
            String(describing: model),
            String(reflecting: model),
            String(describing: Mirror(reflecting: model)),
        ]
        for text in printable {
            let leaked = try EditorFixtures.containsSecret(text); #expect(!leaked)
        }
        #expect(Mirror(reflecting: model).children.isEmpty)
    }

    @Test
    func `spaces and line ends around a pasted value are not part of it`() throws {
        let model = try editor()
        let before = try model.validatedProfile()
        let peer = model.draft.peers[0]
        model.draft.peers[0].publicKey = " \(peer.publicKey)\n"
        model.draft.peers[0].endpoint = "\t\(peer.endpoint) "
        model.draft.peers[0].keepalive = " \(peer.keepalive) "
        model.draft.listenPort = " 51820\n"
        #expect(model.canSave)
        #expect(ProfileEditorModel.endpointValidation(model.draft.peers[0].endpoint) == .valid)
        let after = try model.validatedProfile()
        #expect(after.peers == before.peers)
        #expect(after.interface.listenPort == 51820)
        model.draft.peers[0].publicKey = "\(peer.publicKey) x"
        #expect(!model.canSave)
    }

    @Test
    func `a keepalive of 0 and a domain in capitals leave the imported file its comments in an export`() throws {
        let model = try editor()
        model.draft.peers[0].keepalive = "0"
        model.draft.searchDomains = "Corp.Example"
        let profile = try model.validatedProfile()
        #expect(profile.peers[0].persistentKeepalive == nil)
        #expect(profile.interface.searchDomains == ["corp.example"])
        let plan = planWgQuickExport(profile)
        #expect(plan.fidelity == .originalWithEdits)
        #expect(plan.text.hasPrefix("# WGEX TEST FIXTURE") && !plan.text.contains("PersistentKeepalive"))
    }

    @Test
    func `the Split DNS domains come back when Split DNS is chosen again`() throws {
        let model = try editor()
        model.draft.protection.dnsPolicy = .split(["corp.example", "lab.example"])
        model.chooseDNSPolicy(.systemDefault)
        #expect(model.draft.protection.dnsPolicy == .systemDefault)
        model.chooseDNSPolicy(.tunnelAll)
        #expect(model.draft.protection.dnsPolicy == .tunnelAll)
        model.chooseDNSPolicy(.split([]))
        #expect(model.draft.protection.dnsPolicy == .split(["corp.example", "lab.example"]))
    }
}
