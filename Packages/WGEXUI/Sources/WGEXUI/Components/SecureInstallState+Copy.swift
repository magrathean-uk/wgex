// SPDX-License-Identifier: MIT

import SwiftUI
import WGEXCore

/// Compatibility name for the shared secure-install issue.
public typealias SecureInstallIssue = WGEXCore.SecureInstallIssue
/// Compatibility name for the shared secure-install state.
public typealias SecureInstallState = WGEXCore.SecureInstallState

public extension WGEXCore.SecureInstallState {
    /// Card title.
    var title: String {
        switch self {
        case .notReporting: UserStrings.serviceNotResponding
        case .checking: MacStrings.checkingSecureInstall
        case .verified: MacStrings.secureInstallVerified
        case .needsAttention: MacStrings.secureInstallNeedsAttention
        }
    }

    /// Evidence or consequence.
    var detail: String {
        switch self {
        case .notReporting:
            MacStrings.secureInstallNotReporting
        case .checking:
            MacStrings.verifyingTheAppLocationAndThe
        case .verified:
            MacStrings.wGEXIsInApplicationsAndThe
        case .needsAttention(.notInApplications):
            MacStrings.moveWGEXToTheApplications
        case .needsAttention(.bundleWritable):
            MacStrings.secureInstallNeededWGEXCanBe
        case .needsAttention(.serviceNotVerified):
            MacStrings.thePrivilegedServiceCouldNotBe
        case .needsAttention(.serviceOutdated):
            MacStrings.thePrivilegedServiceIsOlder
        }
    }

    /// Action title, if the state has one.
    var actionTitle: String? {
        switch self {
        // Only the person can move the app; asking the service again cannot change the answer.
        case .checking, .verified, .needsAttention(.notInApplications): nil
        case .notReporting: MacStrings.verifyAgain
        case .needsAttention(.bundleWritable): MacStrings.secureInstall
        case .needsAttention(.serviceNotVerified): MacStrings.verifyAgain
        case .needsAttention(.serviceOutdated): MacStrings.updateService
        }
    }

    /// SF Symbol name.
    var glyph: String {
        switch self {
        case .notReporting: "questionmark.circle"
        case .checking: "hourglass"
        case .verified: "checkmark.seal.fill"
        case .needsAttention: "exclamationmark.triangle.fill"
        }
    }

    /// Colour token for the glyph.
    var colour: StateColor {
        switch self {
        case .checking, .notReporting: .unknown
        case .verified: .protected
        case .needsAttention: .blocked
        }
    }
}
