// SPDX-License-Identifier: MIT
#if os(macOS)
    import Darwin

    /// Access-control entries on a file the app is about to fill with keys. A file created in a folder with an inheritable
    /// entry carries that entry, and `fchmod(0600)` does not remove it: "mode 0600" would then not mean owner-only.
    public nonisolated enum FileAccessControl {
        /// Removes every access-control entry from the open file and checks that none is left. A file system with no
        /// entries to hold (some network and removable volumes) passes: nothing can have been inherited there.
        public static func clear(descriptor: Int32) -> Bool {
            if let empty = acl_init(0) {
                _ = acl_set_fd(descriptor, empty)
                acl_free(UnsafeMutableRawPointer(empty))
            }
            return hasNoEntries(descriptor: descriptor)
        }

        public static func hasNoEntries(descriptor: Int32) -> Bool {
            guard let acl = acl_get_fd(descriptor) else { return errno == ENOENT || errno == ENOTSUP }
            defer { acl_free(UnsafeMutableRawPointer(acl)) }
            var entry: acl_entry_t?
            return acl_get_entry(acl, Int32(ACL_FIRST_ENTRY.rawValue), &entry) != 0
        }
    }
#endif
