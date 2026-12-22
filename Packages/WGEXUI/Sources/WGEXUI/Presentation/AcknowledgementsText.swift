// SPDX-License-Identifier: MIT

import Foundation

/// The third-party notices bundled with an app as `THIRD_PARTY_NOTICES.md` (the repository's one root file). The Mac and
/// iPhone and iPad apps read it the same way; a build that lacks it says so instead of showing nothing.
public nonisolated enum AcknowledgementsText {
    public static let resourceName = "THIRD_PARTY_NOTICES"

    /// The notices, or nil when the file is missing or unreadable.
    public static func load(bundle: Bundle = .main) -> String? {
        guard let url = bundle.url(forResource: resourceName, withExtension: "md"),
              let text = try? String(contentsOf: url, encoding: .utf8), !text.isEmpty else { return nil }
        return text
    }
}
