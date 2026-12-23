// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Darwin
import Foundation
import WGEXCore

/// Owner, mode and access control list of one filesystem object, as the safety check needs them.
public struct HookPathMetadata: Sendable, Equatable {
    public var owner: UInt32
    public var mode: UInt16
    public var isCharacterDevice: Bool
    /// An access control entry lets someone write, add, delete or change permissions, or the list could not be read.
    public var aclWritable: Bool

    public init(owner: UInt32, mode: UInt16, isCharacterDevice: Bool = false, aclWritable: Bool = false) {
        self.owner = owner; self.mode = mode; self.isCharacterDevice = isCharacterDevice; self.aclWritable = aclWritable
    }

    /// Root-owned and not writable by group or others, by mode or by access control list.
    internal var isTrusted: Bool {
        owner == 0 && mode & 0o022 == 0 && !aclWritable
    }
}

/// Consent pins the hook's text, not what the text runs. A root hook that names `/Users/me/bin/tool`, or a file in a folder
/// the user can write to, runs whatever the user (or malware running as them) puts there. So a hook is refused, at consent
/// and again just before it runs, when an absolute path in it names a file, or any folder above one, that is not
/// root-owned or is writable by group or others, or that has an access control entry which allows a change to anyone. A
/// file that does not exist yet is judged by the folders above it, starting at the real path of the deepest folder that
/// exists (so `/tmp/x.sh` is judged as `/private/tmp`, which is mode 1777).
///
/// Limits, on purpose: only absolute paths in the text are inspected. Relative commands resolve through the fixed
/// `PATH=/usr/bin:/bin:/usr/sbin:/sbin`; a path built by the shell (`$HOME`, `~`, command substitution, globs) is not
/// seen; a check at one moment does not bind the file at the moment of use.
/// `/dev` character devices (`/dev/null`) are exempt because they are world-writable by design.
public struct HookPathSafety: Sendable {
    /// Metadata of `path` without following a final symlink; nil when nothing exists there.
    public typealias Inspect = @Sendable (String) -> HookPathMetadata?
    /// `path` with every symlink resolved; nil when it does not resolve.
    public typealias Resolve = @Sendable (String) -> String?

    private let inspect: Inspect
    private let resolve: Resolve

    public init(inspect: @escaping Inspect = HookPathSafety.systemInspect, resolve: @escaping Resolve = HookPathSafety.systemResolve) {
        self.inspect = inspect; self.resolve = resolve
    }

    /// The first untrusted existing path in `command`'s absolute-path tokens (the file or a folder above it), or nil.
    public func firstUntrustedPath(in command: String) -> String? {
        for token in HookPaths.absolutePaths(in: command) {
            // A path that does not exist yet is checked from its deepest existing ancestor: whoever can write there can create
            // the file later, and root would run it.
            let start = inspect(token) != nil ? token : deepestExistingAncestor(of: token)
            if let bad = untrusted(chainOf: start) { return bad }
            if let real = resolve(start), real != start, let bad = untrusted(chainOf: real) { return bad }
        }
        return nil
    }

    private func deepestExistingAncestor(of path: String) -> String {
        var current = path
        while current != "/", inspect(current) == nil {
            let parent = (current as NSString).deletingLastPathComponent
            current = parent.isEmpty ? "/" : parent
        }
        return current
    }

    private func untrusted(chainOf path: String) -> String? {
        var current = path
        var isLeaf = true
        while true {
            if let metadata = inspect(current), !(isLeaf && metadata.isCharacterDevice), !metadata.isTrusted { return current }
            isLeaf = false
            guard current != "/" else { return nil }
            let parent = (current as NSString).deletingLastPathComponent
            current = parent.isEmpty ? "/" : parent
        }
    }

    public static let systemInspect: Inspect = { path in
        var info = stat()
        guard lstat(path, &info) == 0 else { return nil }
        // An unreadable list counts as writable.
        let aclWritable = (try? SecureBundleDescriptor.aclAllowsMutation(atPath: path)) ?? true
        return HookPathMetadata(
            owner: info.st_uid, mode: info.st_mode, isCharacterDevice: info.st_mode & S_IFMT == S_IFCHR, aclWritable: aclWritable,
        )
    }

    public static let systemResolve: Resolve = { path in
        guard let resolved = realpath(path, nil) else { return nil }
        defer { free(resolved) }
        return String(cString: resolved)
    }
}
