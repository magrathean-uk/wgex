// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore

private struct IgnoredDirectiveTests {
    @Test(arguments: ["PreUp", "PostUp", "PreDown", "PostDown"])
    func `hook text is kept verbatim in the profile and original and round trips`(key: String) throws {
        let command = "fixture-command --option fixture-value"
        let parsed = try parseWgQuick(Array(CodecFixtures.minimal(interface: "\(key) = \(command) # trailing note").utf8))
        let hook = try #require(parsed.profile.hooks.first)
        #expect(hook.text == command)
        #expect(hook.retained)
        #expect(parsed.original.text.contains(command))
        let exported = try exportOriginalWgQuick(parsed.original, secrets: parsed.secrets)
        var second: ParsedConfiguration?
        try exported.bytes.withUnsafeBytes { second = try parseWgQuick(Array($0)) }
        guard let reparsed = consume second else { Issue.record("Expected a reparsed configuration"); return }
        #expect(reparsed.profile.hooks == parsed.profile.hooks)
        #expect(reparsed.profile.interface == parsed.profile.interface)
        #expect(reparsed.profile.peers == parsed.profile.peers)
    }

    @Test(arguments: ["PreUp", "PostUp", "PreDown", "PostDown"])
    func `key-shaped hook text is not stored anywhere`(key: String) throws {
        let secret = try CodecFixtures.key("client2.key")
        let parsed = try parseWgQuick(Array(CodecFixtures.minimal(interface: "\(key) = fixture --token \(secret)").utf8))
        let hook = try #require(parsed.profile.hooks.first)
        #expect(!hook.retained)
        #expect(hook.text.isEmpty)
        #expect(!parsed.original.text.contains(secret))
        #expect(parsed.original.wasRedacted)
        let encoded = try JSONEncoder().encode(parsed.profile)
        #expect(encoded.range(of: Data(secret.utf8)) == nil)
        #expect(parsed.profile.hooksConsentHash == nil)
        let note = try #require(parsed.diagnostics.first { $0.code == .ignoredHook })
        #expect(note.hookOutcome == .removedKeyMaterial)
        #expect(!note.hookRetained)
        #expect(note.message.contains("removed because it contained key material"))
        #expect(!note.message.contains(secret))
    }

    @Test func `empty hook is reported as removed and a normal hook as retained`() throws {
        let empty = try parseWgQuick(Array(CodecFixtures.minimal(interface: "PostUp =").utf8))
        let gone = try #require(empty.diagnostics.first { $0.code == .ignoredHook })
        #expect(gone.hookOutcome == .removedEmpty)
        #expect(!gone.hookRetained)
        #expect(gone.message.contains("empty"))
        #expect(empty.profile.hooks.isEmpty)
        let kept = try parseWgQuick(Array(CodecFixtures.minimal(interface: "PostUp = echo up").utf8))
        let note = try #require(kept.diagnostics.first { $0.code == .ignoredHook })
        #expect(note.hookOutcome == .retained)
        #expect(note.hookRetained)
    }

    @Test(arguments: ["PreUp", "PostUp", "PreDown", "PostDown"])
    func `ignored hooks have a distinct warning`(key: String) throws {
        let parsed = try parseWgQuick(Array(CodecFixtures.minimal(interface: "\(key)=fixture").utf8))
        #expect(parsed.diagnostics.contains { $0.code == .ignoredHook && $0.severity == .warning && $0.hook != nil })
        #expect(!parsed.diagnostics.contains { $0.code == .unsupportedSetting })
    }

    @Test(arguments: ["FwMark = 0xca6c", "SaveConfig = true"])
    func `fwmark and saveconfig are ignored with an explanation`(line: String) throws {
        let parsed = try parseWgQuick(Array(CodecFixtures.minimal(interface: line).utf8))
        let found = try #require(parsed.diagnostics.first { $0.code == .unsupportedSetting })
        #expect(found.severity == .warning)
        #expect(found.line != nil)
        #expect(found.message.contains("ignored"))
        #expect(found.message != UserStrings.diagnostic(.unsupportedSetting))
        #expect(!found.message.contains("Apple"))
        #expect(parsed.profile.hooks.isEmpty)
        #expect(!parsed.profile.interface.installsNoRoutes)
    }
}
