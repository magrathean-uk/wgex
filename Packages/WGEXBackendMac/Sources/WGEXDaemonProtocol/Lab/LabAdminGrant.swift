// SPDX-License-Identifier: MIT

#if WGEX_LAB_BUILD
    import Foundation

    /// File metadata the lab admin grant needs, from `lstat` (links are not followed).
    public struct LabFixtureStatus: Sendable, Hashable {
        /// True for a regular file (not a link, directory or device).
        public var isRegularFile: Bool
        /// Owner uid.
        public var ownerUID: uid_t
        /// Owner gid.
        public var ownerGID: gid_t
        /// Permission bits (`st_mode & 07777`).
        public var permissions: UInt16

        /// Creates a status.
        public init(isRegularFile: Bool, ownerUID: uid_t, ownerGID: gid_t, permissions: UInt16) {
            self.isRegularFile = isRegularFile
            self.ownerUID = ownerUID
            self.ownerGID = ownerGID
            self.permissions = permissions
        }
    }

    /// Read-only `lstat`, injected so the grant can be tested.
    public protocol LabFixtureInspecting: Sendable {
        /// Metadata of `path`, or nil when it does not exist.
        func status(atPath path: String) -> LabFixtureStatus?
    }

    /// The real file system (read-only).
    public struct SystemLabFixtureInspector: LabFixtureInspecting {
        /// Creates an inspector.
        public init() {}

        /// `lstat` of `path`.
        public func status(atPath path: String) -> LabFixtureStatus? {
            var info = stat()
            guard lstat(path, &info) == 0 else { return nil }
            return LabFixtureStatus(
                isRegularFile: info.st_mode & S_IFMT == S_IFREG, ownerUID: info.st_uid, ownerGID: info.st_gid,
                permissions: UInt16(info.st_mode & 0o7777),
            )
        }
    }

    /// Lab-only stand-in for the administrator dialog (ADR-017). Compiled only with `WGEX_LAB_BUILD`.
    ///
    /// Honoured only when all of these hold, checked by the app and again, independently, by the daemon:
    /// the module was compiled for the lab; `kern.hv_vmm_present == 1`; `/var/db/wgex-lab-host` is a root-owned 0644
    /// regular file; and ``fixturePath`` is a root:wheel 0644 regular file that the lab operator created for this run
    /// (`just lab admin-grant`, removed by `--restore`). Nothing here can be supplied by the environment.
    ///
    /// The app then sends ``token`` instead of an authorisation external form. The daemon never trusts it on the
    /// app's word: it honours the token only after its own full check, and records that the admin step was
    /// granted by the lab fixture. It does not touch `AdminRightPolicy`, which still guards the real path.
    public struct LabAdminGrant: Sendable {
        /// Root-owned lab marker (the same file as `LabGuard.markerPath`).
        public static let markerPath = "/var/db/wgex-lab-host"
        /// Root-owned fixture the lab operator creates on purpose for one run.
        public static let fixturePath = "/var/db/wgex-lab-admin-grant"
        /// The line the daemon log, the daemon diagnostics and the evidence header carry for a fixture-granted step.
        public static let recordedLine = "admin authorisation: lab fixture"

        private static let externalFormLength = 32 // AuthorizationExternalForm, without a Security import

        /// Sent in place of an authorisation external form; the same length, so shape checks are unchanged.
        public static let token: Data = {
            var bytes = Data("WGEX-LAB-ADMIN-FIXTURE-v1".utf8)
            bytes.append(Data(count: externalFormLength - bytes.count))
            return bytes
        }()

        private let compiledForLab: Bool
        private let sysctl: any SysctlReading
        private let files: any LabFixtureInspecting

        /// The grant for the running process.
        public init() {
            self.init(compiledForLab: true, sysctl: SystemSysctl(), files: SystemLabFixtureInspector())
        }

        /// Test seam: the compile-time condition is injectable only inside this package.
        package init(compiledForLab: Bool, sysctl: any SysctlReading, files: any LabFixtureInspecting) {
            self.compiledForLab = compiledForLab
            self.sysctl = sysctl
            self.files = files
        }

        /// True only when every condition holds; stops at the first failure.
        public func isHonoured() -> Bool {
            guard compiledForLab, HypervisorPresence.isVirtualMachine(sysctl),
                  Self.isRootOwned(files.status(atPath: Self.markerPath), group: nil),
                  Self.isRootOwned(files.status(atPath: Self.fixturePath), group: 0)
            else { return false }
            return true
        }

        private static func isRootOwned(_ status: LabFixtureStatus?, group: gid_t?) -> Bool {
            guard let status else { return false }
            return status.isRegularFile && status.ownerUID == 0 && status.permissions == 0o644
                && (group == nil || status.ownerGID == group)
        }
    }
#endif
