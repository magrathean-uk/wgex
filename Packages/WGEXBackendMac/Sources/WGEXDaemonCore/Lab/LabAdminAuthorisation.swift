// SPDX-License-Identifier: MIT

#if WGEX_LAB_BUILD
    import Foundation
    import WGEXDaemonProtocol

    public extension DaemonAuthorisation {
        /// Lab-only: honours ``LabAdminGrant/token`` as the administrator right, in place of the dialog's external form.
        ///
        /// The daemon decides on its own: it needs the full `LabGuard` and the lab grant fixture (both read here, never
        /// from the request), and a peer that is root or the console user. Anything else, including a token sent to a
        /// daemon that does not honour it, goes to `base` unchanged, which is the real path with `AdminRightPolicy`.
        /// `record` runs once per honoured check, before the grant is reported.
        func addingLabFixtureAdmin(
            labGuard: LabGuard = LabGuard(), grant: LabAdminGrant = LabAdminGrant(), record: @escaping @Sendable () -> Void,
        ) -> DaemonAuthorisation {
            let base = self
            return DaemonAuthorisation(
                isConsoleUser: base.isConsoleUser,
                hasAdminRight: { bytes, peer in
                    if bytes == LabAdminGrant.token, labGuard.isLabHost(), grant.isHonoured() {
                        let permittedPeer = peer.uid == 0 ? true : await base.isConsoleUser(peer)
                        if permittedPeer {
                            record()
                            return true
                        }
                    }
                    return await base.hasAdminRight(bytes, peer)
                },
                isAppClient: base.isAppClient,
            )
        }
    }
#endif
