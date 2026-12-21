// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// DNS and MTU observations do not themselves invalidate established LAN states.
package struct PFUnderlayIdentity: Equatable {
    package let v4: UInt32?
    package let v6: UInt32?
    package let names: [String]
    package let primary4: String?
    package let primary6: String?
    package init(_ value: UnderlaySnapshot) {
        v4 = value.v4; v6 = value.v6; names = value.interfaceNames.sorted()
        primary4 = value.interfaceV4Name; primary6 = value.interfaceV6Name
    }
}
