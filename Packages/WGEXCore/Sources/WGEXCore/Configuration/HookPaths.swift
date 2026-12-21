// SPDX-License-Identifier: MIT

/// The absolute paths a hook line names, found by text alone. The importer's review and the daemon's consent and run-time
/// checks share this one tokenizer, so what the user is warned about is what the daemon inspects.
public enum HookPaths {
    /// Places an ordinary user, or any process of theirs, can write to. A root hook that names a file here runs whatever
    /// that user (or malware running as them) put there.
    public static let userWritablePrefixes = [
        "/Users",
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "/private/var/tmp",
        "/var/folders",
        "/private/var/folders",
    ]

    /// Every token of `text` that starts with `/`, after splitting on whitespace, quotes, shell operators and `=`.
    /// Globs and variables are not expanded: a token is a candidate, and a candidate that names nothing is ignored.
    public static func absolutePaths(in text: String) -> [String] {
        let separators: Set<Character> = [" ", "\t", ";", "|", "&", "<", ">", "(", ")", "\"", "'", "`", "=", "{", "}", ",", ":"]
        return text.split(whereSeparator: { separators.contains($0) }).map(String.init).filter { $0.hasPrefix("/") }
    }

    /// True for a path in, or equal to, one of ``userWritablePrefixes``.
    public static func isUserWritableLocation(_ path: String) -> Bool {
        userWritablePrefixes.contains { path == $0 || path.hasPrefix($0 + "/") }
    }
}

public extension HookLine {
    /// The paths in this hook that lie in a location any user can write to (shown as a warning in the review).
    var userWritablePaths: [String] {
        HookPaths.absolutePaths(in: text).filter(HookPaths.isUserWritableLocation)
    }
}
