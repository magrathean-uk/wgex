// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXUI

private struct ImportReviewTests {
    @Test(arguments: [["0.0.0.0/0"], ["0.0.0.0/1", "128.0.0.0/1"]])
    func `full IPv4 import blocks IPv6 without asking, keeps the picker and confirms the selected policy`(_ routes: [String]) throws {
        var bytes = try EditorFixtures.bytes("single-peer-full-tunnel")
        let original = Array("AllowedIPs = 0.0.0.0/0".utf8)
        let start = try #require(bytes.indices.first { bytes[$0...].starts(with: original) })
        bytes.replaceSubrange(start ..< start + original.count, with: "AllowedIPs = \(routes.joined(separator: ", "))".utf8)
        let parsed = try parseWgQuick(&bytes, name: "Home")
        #expect(parsed.diagnostics.contains { $0.code == .ipv6BlockedIPv4Only && $0.severity == .warning })
        #expect(!parsed.diagnostics.contains { $0.severity == .error })
        let model = ImportReviewModel(parsed: consume parsed)
        #expect(model.showsIPv6PolicyChoice)
        #expect(model.ipv6Policy == .blockOutside)
        #expect(model.errors.isEmpty)
        #expect(model.canImport)
        var confirmedPolicy: IPv6Policy?
        #expect(model.confirm { profile, _ in confirmedPolicy = profile.protection.ipv6Policy })
        #expect(confirmedPolicy == .blockOutside)
        model.ipv6Policy = .allowOutside
        #expect(model.canImport)
        #expect(model.confirm { profile, _ in confirmedPolicy = profile.protection.ipv6Policy })
        #expect(confirmedPolicy == .allowOutside)
    }

    @Test
    func `a tunnel that already routes IPv6 into itself gets no IPv6 line and no picker`() throws {
        var bytes = try EditorFixtures.bytes("single-peer-full-tunnel")
        let original = Array("AllowedIPs = 0.0.0.0/0".utf8)
        let start = try #require(bytes.indices.first { bytes[$0...].starts(with: original) })
        bytes.replaceSubrange(start ..< start + original.count, with: "AllowedIPs = 0.0.0.0/0, ::/0".utf8)
        let model = try ImportReviewModel(parsed: parseWgQuick(&bytes, name: "Home"))
        #expect(!model.showsIPv6PolicyChoice)
        #expect(!model.warnings.contains { $0.code == .ipv6BlockedIPv4Only })
    }

    @Test
    func `dual stack import keeps tunnel IPv6 without a policy choice`() throws {
        let model = try ImportReviewModel(parsed: EditorFixtures.parsed())
        #expect(!model.showsIPv6PolicyChoice)
        #expect(model.ipv6Policy == .tunnel)
        #expect(model.canImport)
    }

    @Test
    func `IPv6 default does not clear unrelated diagnostics`() throws {
        var parsed = try EditorFixtures.parsed("single-peer-full-tunnel")
        parsed.profile.interface.addresses = []
        let model = ImportReviewModel(parsed: consume parsed)
        #expect(model.showsIPv6PolicyChoice)
        #expect(model.errors.contains { $0.code == .noAddresses })
        #expect(!model.canImport)
    }

    @Test
    func `exclusions in the file are a row of their own and the routes no longer say all traffic`() throws {
        #expect(try ImportReviewModel(parsed: EditorFixtures.parsed()).summary.exclusions == nil)
        let text = try String(decoding: EditorFixtures.bytes(), as: UTF8.self)
            .replacingOccurrences(of: "[Interface]\n", with: "[Interface]\n# WGEX-Exclude = 192.0.2.0/24, files.example, 8080/tcp\n")
        let model = try ImportReviewModel(parsed: parseWgQuick(Array(text.utf8), name: "Home"))
        #expect(model.summary.exclusions == "192.0.2.0/24, files.example, 8080/tcp")
        #expect(model.summary.routes == "All traffic except exclusions")
        let warning = try #require(model.warnings.first { $0.code == .exclusionsInComment && $0.line != nil })
        #expect(model.canImport)
        // The row of a list of several tunnels names both as well.
        #expect(model.listNotes.first == "Exclusions: 192.0.2.0/24, files.example, 8080/tcp")
        #expect(model.listNotes.contains { $0.hasSuffix(warning.message) })
        #expect(Set(model.listNotes).count == model.listNotes.count)
    }

    @Test
    func `clean import invokes only the selected injected action`() throws {
        let model = try ImportReviewModel(parsed: EditorFixtures.parsed())
        #expect(model.canImport)
        var imported = false
        let success = model.confirm { profile, secrets in
            imported = true
            #expect(profile.name == "Home")
            #expect(secrets.references.count > 0)
        }
        #expect(success && imported)
        #expect(!model.isConfirming)
    }

    @Test
    func `errors block confirmation warnings remain grouped and actionable`() throws {
        var parsed = try EditorFixtures.parsed()
        parsed.profile.interface.addresses = []
        parsed.profile.protection.dnsPolicy = .systemDefault
        let model = ImportReviewModel(parsed: consume parsed)
        #expect(!model.errors.isEmpty)
        #expect(!model.warnings.isEmpty)
        #expect(!model.canImport)
        var invoked = false
        let confirmed = model.confirm { _, _ in invoked = true }
        #expect(!confirmed && !invoked)
    }

    @Test
    func `duplicates distinguish interface public key and case insensitive name`() throws {
        let parsed = try EditorFixtures.parsed()
        var sameName = TunnelProfile(name: "home")
        sameName.interface.publicKey = try PublicKey(rawValue: Data(repeating: 99, count: 32))
        var sameKey = parsed.profile
        sameKey.name = "Another name"
        let model = ImportReviewModel(parsed: consume parsed, existingProfiles: [sameName, sameKey])
        #expect(model.duplicates.count == 2)
        #expect(model.duplicates.contains { $0.sameName && !$0.samePublicKey })
        #expect(model.duplicates.contains { !$0.sameName && $0.samePublicKey })
        #expect(model.keyInUseElsewhere)
        #expect(model.warnings.contains { $0.code == .keyInUseElsewhere })
        model.name = "New name"
        #expect(model.duplicates.count == 1)
        #expect(model.canImport)
        model.name = ""
        #expect(!model.canImport)
    }

    @Test
    func `replacing a tunnel leaves its own key out of the duplicate check but not another tunnel's`() throws {
        let parsed = try EditorFixtures.parsed()
        var target = parsed.profile
        target.name = "Target"
        let other = TunnelProfile(
            id: UUID(), name: "Other", interface: parsed.profile.interface, peers: parsed.profile.peers,
            secrets: parsed.profile.secrets, protection: parsed.profile.protection,
        )
        let model = ImportReviewModel(parsed: consume parsed, existingProfiles: [target, other])
        model.name = "New name"
        #expect(model.keyInUseElsewhere)
        model.replacingID = target.id
        #expect(model.keyInUseElsewhere)
        #expect(model.duplicates.map(\.id) == [other.id])
        model.replacingID = nil
        model.existingProfiles = [target]
        #expect(model.keyInUseElsewhere)
        model.replacingID = target.id
        #expect(!model.keyInUseElsewhere)
        #expect(model.duplicates.isEmpty)
        #expect(!model.warnings.contains { $0.code == .keyInUseElsewhere })
        #expect(model.canImport)
    }

    @Test
    func `choosing Replace accepts the same key and the choice stays offered`() throws {
        let parsed = try EditorFixtures.parsed()
        var target = parsed.profile
        target.name = "Target"
        let model = ImportReviewModel(parsed: consume parsed, existingProfiles: [target])
        model.name = "Renamed"
        #expect(model.replacementCandidate == target.id)
        #expect(model.keyInUseElsewhere)
        model.setReplacing(true)
        #expect(model.replacingID == target.id)
        #expect(model.replacementCandidate == target.id)
        #expect(!model.keyInUseElsewhere)
        #expect(model.canImport)
        model.setReplacing(false)
        #expect(model.replacingID == nil)
        #expect(model.keyInUseElsewhere)
    }

    @Test
    func `replacement review identifies removed and supplied PSKs by peer`() throws {
        var parsed = try EditorFixtures.parsed()
        let supplied = parsed.profile.peers[0].publicKey
        parsed.profile.peers[0].hasPresharedKey = true
        let removed = try PublicKey(rawValue: Data(repeating: 75, count: 32))
        var previous = parsed.profile
        previous.peers.append(PeerConfiguration(publicKey: removed, hasPresharedKey: true, allowedIPs: []))
        let model = ImportReviewModel(parsed: consume parsed, existingProfiles: [previous])
        #expect(model.replacementPSKChanges.removed.isEmpty)
        #expect(model.replacementPSKChanges.supplied.isEmpty)
        model.setReplacing(true)
        #expect(model.replacementPSKChanges.removed == [removed])
        #expect(model.replacementPSKChanges.supplied == [supplied])
        model.setReplacing(false)
        #expect(model.replacementPSKChanges.removed.isEmpty)
    }

    @Test
    func `parser errors can be reviewed without inventing a valid profile`() {
        let error = ConfigParseError.diagnostics([ConfigDiagnostic(severity: .error, code: .limitExceeded)])
        let model = ImportReviewModel(parseError: error, name: "Home")
        #expect(model.errors.map(\.code) == [.limitExceeded])
        #expect(model.warnings.isEmpty)
        #expect(!model.canImport)
        #expect(model.duplicates.isEmpty)
        model.name = "Changed"
        let invoked = model.confirm { _, _ in Issue.record("Rejected input cannot be imported") }
        #expect(!invoked)
    }

    @Test
    func `a changed list keeps what was entered and ends Replace only when its tunnel changed`() throws {
        let model = try ImportReviewModel(parsed: EditorFixtures.parsed())
        let home = TunnelProfile(name: "Home")
        let other = TunnelProfile(name: "Other")
        model.name = "home"
        model.refreshExisting([home])
        #expect(model.name == "home" && model.duplicates.map(\.id) == [home.id])
        model.setReplacing(true)
        var protected = home
        protected.protection.killSwitch.toggle()
        model.refreshExisting([protected, other])
        #expect(model.replacementTarget == home.id, "the same tunnel with another setting")
        model.refreshExisting([other])
        #expect(model.name == "home" && !model.isReplacing)
        model.refreshExisting([home, other])
        #expect(model.replacementCandidate == home.id && !model.isReplacing, "Replace is chosen again")
        model.setReplacing(true)
        let successor = TunnelProfile(name: "Home")
        model.refreshExisting([successor])
        #expect(model.replacementCandidate == successor.id && !model.isReplacing)
        model.setReplacing(true)
        var renamed = successor
        renamed.name = "HOME"
        model.refreshExisting([renamed])
        #expect(!model.isReplacing, "the person agreed to another name")
    }

    @Test
    func `a Replace choice set aside by another name does not come back for a tunnel with a new key`() throws {
        let model = try ImportReviewModel(parsed: EditorFixtures.parsed())
        let home = TunnelProfile(name: "Home")
        model.refreshExisting([home])
        model.setReplacing(true)
        model.name = "Travel"
        #expect(!model.isReplacing)
        model.refreshExisting([home, TunnelProfile(name: "Other")])
        model.name = "Home"
        #expect(model.replacementTarget == home.id, "the same tunnel is still the one that was chosen")
        model.name = "Travel"
        var rekeyed = home
        rekeyed.interface.publicKey = try PublicKey(rawValue: Data(repeating: 75, count: 32))
        model.refreshExisting([rekeyed])
        model.name = "Home"
        #expect(model.replacementCandidate == home.id && !model.isReplacing, "Replace is chosen again")
    }

    @Test
    func `ignored hooks remain warnings in import review`() throws {
        let model = try ImportReviewModel(parsed: EditorFixtures.parsed("with-hooks-rejected"))
        #expect(model.errors.isEmpty)
        #expect(model.warnings.contains { $0.code == .ignoredHook })
        #expect(model.canImport)
    }

    @Test
    func `erased parser errors preserve diagnostics and unknown errors stay opaque`() {
        let erased: any Error = ConfigParseError.diagnostics([ConfigDiagnostic(severity: .error, code: .invalidCIDR)])
        let parserReview = ImportReviewModel(parseError: erased)
        #expect(parserReview.errors.map(\.code) == [.invalidCIDR])
        let unknown = ImportReviewModel(parseError: CocoaError(.fileReadNoSuchFile))
        #expect(!unknown.canImport)
        #expect(unknown.errors.map(\.message) == [EditorStrings.importFailed])
    }

    @Test
    func `callback failure leaves review available and descriptions redacted`() throws {
        let model = try ImportReviewModel(parsed: EditorFixtures.parsed())
        let success = model.confirm { _, _ in throw ConfigurationError.invalidPort }
        #expect(!success && model.actionFailed && model.canImport)
        let leaked = try EditorFixtures.containsSecret(String(describing: model) + String(reflecting: model))
        #expect(!leaked)
        #expect(Mirror(reflecting: model).children.isEmpty)
    }
}

private extension ImportReviewTests {
    @Test(arguments: [
        ("192.0.2.53, team.example, corp.example", "192.0.2.53 · Search domains: team.example, corp.example"),
        ("192.0.2.53", "192.0.2.53"),
        ("team.example", "None · Search domains (not used without a DNS server): team.example"),
        (", ,", "None"),
    ])
    func `the review shows the search domains a file imports`(line: String, shown: String) throws {
        var text = try String(decoding: EditorFixtures.bytes(), as: UTF8.self)
            .split(separator: "\n", omittingEmptySubsequences: false).filter { !$0.hasPrefix("DNS") }.joined(separator: "\n")
        text = text.replacingOccurrences(of: "[Interface]\n", with: "[Interface]\nDNS = \(line)\n")
        let model = try ImportReviewModel(parsed: parseWgQuick(Array(text.utf8), name: "Home"))
        #expect(model.summary.dns == shown)
        #expect(model.listNotes.filter { $0.hasPrefix("Search domains") }.count == (shown.contains("Search domains") ? 1 : 0))
    }
}
