// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore

internal extension MobileProfileRepository {
    /// What the system manager is handed: the profile without its kept original text, which stays in the app's own document.
    static func wire(_ profile: TunnelProfile) -> TunnelProfile {
        var copy = profile
        copy.original = nil
        return copy
    }

    static func references(_ profile: TunnelProfile) -> [Data] {
        var result: [Data] = []
        let all = [profile.secrets.privateKey] + Array(profile.secrets.presharedKeys.values)
            + Array(profile.secrets.carrierCredentials.values)
        for case let .keychain(reference) in all where !result.contains(reference) {
            result.append(reference)
        }
        return result
    }

    static func retired(previous: TunnelProfile?, saved: TunnelProfile) -> [Data] {
        let kept = Set(references(saved))
        return (previous.map(references) ?? []).filter { !kept.contains($0) }
    }
}
