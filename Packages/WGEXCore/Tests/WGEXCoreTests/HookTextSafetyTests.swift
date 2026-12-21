// SPDX-License-Identifier: MIT
import Testing
@testable import WGEXCore

/// A hook is one line that root will run and the user must be able to read whole. Text the `.conf` parser rejects in any file
/// (control and Unicode format characters) must not slip in through a profile document either.
private struct HookTextSafetyTests {
    private func profile(_ text: String) -> TunnelProfile {
        var profile = TunnelProfile(name: "Hooks")
        profile.hooks = [HookLine(phase: .postUp, text: text, classification: HookClassification(category: .notConvertible))]
        return profile
    }

    @Test(arguments: [
        "a\nb",
        "a\rb",
        "a\u{0}b",
        "a\u{7}b",
        "a\u{85}b",
        "a\u{202E}b",
        "a\u{200B}b",
        "a\u{FEFF}b",
        "a\u{2028}b",
        "a\u{2029}b"
    ])
    func `control and format characters make hook text unsafe, and profile validation refuses it`(text: String) {
        #expect(HookLine(phase: .postUp, text: text, classification: .init(category: .notConvertible)).hasUnsafeCharacters)
        #expect(profile(text).validate().contains { $0.severity == .error && $0.code == .controlCharacter })
    }

    @Test
    func `a plain command, with a tab and non-ASCII letters, is safe`() {
        #expect(!HookLine(phase: .postUp, text: "echo\tgrüße ok", classification: .init(category: .notConvertible)).hasUnsafeCharacters)
    }

    @Test
    func `paths in user-writable places are found for the review warning`() {
        let line = HookLine(
            phase: .preUp, text: "/usr/bin/curl -o /tmp/x \"/Users/a/run.sh\" --f=/var/folders/zz/q /usr/bin/true",
            classification: .init(category: .notConvertible),
        )
        #expect(line.userWritablePaths == ["/tmp/x", "/Users/a/run.sh", "/var/folders/zz/q"])
    }
}
