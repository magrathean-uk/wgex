// SPDX-License-Identifier: MIT

import Foundation

/// The third-party notices bundled with an app as `THIRD_PARTY_NOTICES.md` (the repository's one root file). The Mac,
/// iPhone and iPad, and Apple TV apps read it the same way; a build that lacks it says so instead of showing nothing.
public nonisolated enum AcknowledgementsText {
    public static let resourceName = "THIRD_PARTY_NOTICES"

    /// The notices, or nil when the file is missing or unreadable.
    public static func load(bundle: Bundle = .main) -> String? {
        guard let url = bundle.url(forResource: resourceName, withExtension: "md"),
              let text = try? String(contentsOf: url, encoding: .utf8), !text.isEmpty else { return nil }
        return text
    }

    /// The text in blocks of `lines` lines, in order and complete. Apple TV scrolls by moving the focus from block to block.
    public static func blocks(of text: String, lines: Int = 16) -> [String] {
        let all = text.split(separator: "\n", omittingEmptySubsequences: false)
        return stride(from: 0, to: all.count, by: lines).map { start in
            all[start ..< min(start + lines, all.count)].joined(separator: "\n")
        }
    }
}
