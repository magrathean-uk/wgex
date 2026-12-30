// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// "N found in WireGuard, M imported": every official WireGuard tunnel `scutil --nc list` shows, set against the names this
    /// setup run imported, so nothing is left behind unseen. Names and states only; WGEXUI cannot read another app's tunnel
    /// settings and does not try.
    public nonisolated struct MigrationReconciliation: Equatable, Sendable {
        public struct Tunnel: Equatable, Sendable {
            public var name: String
            /// "on", "off", "off, On-Demand on" or "unknown".
            public var stateWord: String
            public var imported: Bool
        }

        public var tunnels: [Tunnel]

        /// Nil when the scan saw no official tunnel (nothing to account for).
        public init?(scan: MigrationVPNScan, importedNames: [String]) {
            guard !scan.officialTunnels.isEmpty else { return nil }
            var remaining = importedNames.map(Self.key)
            let names = scan.officialTunnels.map { Self.key($0.name) }
            // Every exact name first: "home" must not claim the import of a tunnel that is itself called "home 2".
            var imported = names.map { name -> Bool in
                guard let hit = remaining.firstIndex(of: name) else { return false }
                remaining.remove(at: hit)
                return true
            }
            for index in names.indices where !imported[index] {
                guard let hit = remaining.firstIndex(where: { Self.isRenumbered($0, of: names[index]) }) else { continue }
                remaining.remove(at: hit)
                imported[index] = true
            }
            tunnels = zip(scan.officialTunnels, imported).map { service, wasImported in
                Tunnel(name: service.name, stateWord: Self.stateWord(service), imported: wasImported)
            }
        }

        public var foundCount: Int { tunnels.count }
        public var importedCount: Int { tunnels.filter(\.imported).count }
        public var notImportedNames: [String] { tunnels.filter { !$0.imported }.map(\.name) }
        public var isComplete: Bool { notImportedNames.isEmpty }

        /// What the step shows: before any import, what WireGuard has; after, the tally and what is missing.
        public var summary: String {
            MigrationCopy.reconciled(found: foundCount, imported: importedCount)
        }

        public var listing: String {
            MigrationCopy.foundListing(tunnels.map { "\($0.name.isEmpty ? MigrationCopy.unnamedTunnel : $0.name) (\($0.stateWord))" })
        }

        public var notImportedLine: String? {
            isComplete ? nil : MigrationCopy.notImported(MigrationNames.list(notImportedNames))
        }

        /// The WGEX name is the official tunnel's name, or that name with the number an import gave it. Names are all there is
        /// to compare: a tunnel renamed on import does not match.
        package static func sameTunnel(imported: String, official: String) -> Bool {
            let own = key(official), name = key(imported)
            return name == own || isRenumbered(name, of: own)
        }

        private static func key(_ name: String) -> String {
            name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        }

        /// An import that met a name already taken is saved as "name 2", "name 3", … No other ending is its number: "name 1"
        /// or "name 02" is another tunnel's own name.
        private static func isRenumbered(_ imported: String, of name: String) -> Bool {
            guard imported.hasPrefix(name + " ") else { return false }
            let tail = imported.dropFirst(name.count + 1)
            guard let first = tail.first, first != "0", tail != "1" else { return false }
            return tail.allSatisfy { $0.isASCII && $0.isNumber }
        }

        private static func stateWord(_ service: NCService) -> String {
            switch service.state {
            case .connected, .connecting, .disconnecting: MigrationCopy.stateOn
            case .disconnected: service.onDemand == .armed ? MigrationCopy.stateOffOnDemand : MigrationCopy.stateOff
            case .invalid, .unknown: MigrationCopy.stateUnknown
            }
        }
    }
#endif
