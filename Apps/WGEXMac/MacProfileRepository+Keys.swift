// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

#if os(macOS)
    import Foundation
    import WGEXCore
    import WGEXProfileStore

    /// Key identities for a save.
    internal extension MacProfileRepository {
        /// The keys to write and the document to save, refused when the document is invalid or would turn a complete tunnel
        /// back into an incomplete one.
        func validatedKeys(
            _ profile: TunnelProfile, parsed: borrowing ParsedSecrets, previous: TunnelProfile?,
        ) throws -> ([(SecretID, MacKeyBuffer)], TunnelProfile) {
            var saved = profile
            let keys = try prepareKeys(profile, parsed: parsed, previous: previous, saved: &saved)
            let complete = saved.isComplete
            guard complete || previous?.isComplete != true,
                  !(complete ? saved.validate() : saved.storageDiagnostics()).contains(where: { $0.severity == .error })
            else {
                throw ProfileStoreError.invalidDocument
            }
            return (keys, saved)
        }

        static func accounts(_ profile: TunnelProfile) -> [SecretID] {
            let entries: [(SecretRef, SecretID.Kind)] = [(profile.secrets.privateKey, .privateKey)]
                + profile.secrets.presharedKeys.values.map { ($0, .presharedKey) }
                + profile.secrets.carrierCredentials.values.map { ($0, .carrierCredential) }
            return entries.compactMap { reference, kind in
                guard case let .daemonStore(id) = reference else { return nil }
                return SecretID(profileID: profile.id, kind: kind, id: id)
            }
        }

        func prepareKeys(
            _ profile: TunnelProfile, parsed: borrowing ParsedSecrets, previous: TunnelProfile?, saved: inout TunnelProfile,
        ) throws -> [(SecretID, MacKeyBuffer)] {
            let privateID = account(
                profile.secrets.privateKey,
                previous: previous?.secrets.privateKey,
                profile: profile.id,
                kind: .privateKey,
            )
            var keys = try [(privateID, parsed.withKey(profile.secrets.privateKey) { try MacKeyBuffer(SecretBytes(copying: $0)) })]
            saved.secrets.privateKey = .daemonStore(id: privateID.id)
            for (peer, reference) in profile.secrets.presharedKeys {
                let matching = previous?.secrets.presharedKeys.values.first { $0 == reference } ?? previous?.secrets.presharedKeys[peer]
                let id = account(reference, previous: matching, profile: profile.id, kind: .presharedKey)
                try keys.append((id, parsed.withKey(reference) { try MacKeyBuffer(SecretBytes(copying: $0)) }))
                saved.secrets.presharedKeys[peer] = .daemonStore(id: id.id)
            }
            return keys
        }

        func account(_ reference: SecretRef, previous: SecretRef?, profile: UUID, kind: SecretID.Kind) -> SecretID {
            // Reuse the existing destination identity on import replacement as well as editor saves.
            if case let .daemonStore(id) = previous {
                return SecretID(profileID: profile, kind: kind, id: id)
            }
            if case let .daemonStore(id) = reference {
                return SecretID(profileID: profile, kind: kind, id: id)
            }
            return SecretID(profileID: profile, kind: kind)
        }
    }
#endif
